package org.foctet.nan.demo;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.net.wifi.aware.*;
import android.os.Bundle;
import android.os.Debug;
import android.os.SystemClock;
import java.io.File;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Run only on a consenting device with the demo's Nearby permission already granted. */
public final class DiscoveryChecks extends Instrumentation {
    private String observe;

    @Override public void onCreate(Bundle options) {
        super.onCreate(options);
        if (options != null) observe = options.getString("observe");
        start();
    }

    private void await(boolean running, String marker) {
        long deadline = SystemClock.elapsedRealtime() + 10000;
        while (SystemClock.elapsedRealtime() < deadline) {
            String status = MainActivity.status();
            if (MainActivity.running() == running && status.contains(marker)) return;
            if (!MainActivity.running() && running) break;
            SystemClock.sleep(10);
        }
        throw new AssertionError("Expected " + marker + ", got " + MainActivity.status());
    }

    private void sample(Bundle result, int iteration) {
        String[] descriptors = new File("/proc/self/fd").list();
        if (descriptors != null) result.putInt("descriptors_" + iteration, descriptors.length);
        result.putLong("pssKiB_" + iteration, Debug.getPss());
    }

    // Independent OS control. Never send follow-ups or select a peer.
    private void radioControl(Bundle result, boolean subscriber) {
        WifiAwareManager manager = getTargetContext().getSystemService(WifiAwareManager.class);
        CountDownLatch ready = new CountDownLatch(1);
        CountDownLatch found = new CountDownLatch(1);
        CountDownLatch terminated = new CountDownLatch(1);
        class Scan extends AttachCallback {
            WifiAwareSession session;
            boolean stopped;
            @Override public void onAttached(WifiAwareSession value) {
                if (stopped) { value.close(); return; }
                session = value;
                DiscoverySessionCallback events = new DiscoverySessionCallback() {
                    @Override public void onSubscribeStarted(SubscribeDiscoverySession s) { ready.countDown(); }
                    @Override public void onPublishStarted(PublishDiscoverySession s) { ready.countDown(); }
                    @Override public void onSessionTerminated() { terminated.countDown(); }
                    @Override public void onServiceDiscovered(PeerHandle p, byte[] data, List<byte[]> filters) {
                        found.countDown();
                    }
                };
                String service = "_foctet-nan._tcp";
                if (subscriber) {
                    session.subscribe(new SubscribeConfig.Builder().setServiceName(service)
                        .setSubscribeType(SubscribeConfig.SUBSCRIBE_TYPE_ACTIVE).build(), events, null);
                } else {
                    session.publish(new PublishConfig.Builder().setServiceName(service)
                        .setPublishType(PublishConfig.PUBLISH_TYPE_SOLICITED).build(), events, null);
                }
            }
        }
        Scan scan = new Scan();
        try {
            manager.attach(scan, null);
            if (!ready.await(5, TimeUnit.SECONDS)) throw new AssertionError("Discovery did not start");
            result.putString("started", subscriber ? "active" : "solicited");
            sendStatus(1, result);
            if (subscriber) result.putBoolean("service_detected", found.await(15, TimeUnit.SECONDS));
            else terminated.await(30, TimeUnit.SECONDS);
            if (terminated.getCount() == 0) throw new AssertionError("Discovery terminated early");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError("Interrupted");
        } finally {
            runOnMainSync(() -> {
                scan.stopped = true;
                if (scan.session != null) scan.session.close();
            });
        }
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        int outcome = Activity.RESULT_CANCELED;
        try {
            MainActivity activity = (MainActivity)startActivitySync(
                new Intent(getTargetContext(), MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            if (observe != null) {
                if (observe.equals("active") || observe.equals("solicited")) {
                    radioControl(result, observe.equals("active"));
                    outcome = Activity.RESULT_OK;
                    return;
                }
                boolean subscriber = observe.equals("subscribe");
                if (!subscriber && !observe.equals("publish")) throw new AssertionError("Unknown role");
                int matches = 0;
                for (int i = 1; i <= 5; i++) {
                    runOnMainSync(() -> activity.checkDiscovery(subscriber));
                    await(true, subscriber ? "onSubscribeStarted" : "onPublishStarted");
                    await(false, "Discovery registration passed");
                    if (MainActivity.status().contains("onServiceDiscovered")) matches++;
                    result.putInt("completed", i);
                    if (subscriber) result.putInt("windows_with_service", matches);
                    sendStatus(1, result);
                }
                outcome = Activity.RESULT_OK;
                return;
            }
            long[][] elapsed = new long[2][50];
            for (int i = 0; i < 100; i++) {
                boolean subscriber = i % 2 != 0;
                long start = SystemClock.elapsedRealtime();
                runOnMainSync(() -> activity.checkDiscovery(subscriber));
                await(true, subscriber ? "onSubscribeStarted" : "onPublishStarted");
                elapsed[i % 2][i / 2] = SystemClock.elapsedRealtime() - start;
                MainActivity.cancel();
                await(false, "Stopped: cancelled");
                waitForIdleSync();
                result.putInt("completed", i + 1);
                if (i == 9 || i == 49 || i == 99) sample(result, i + 1);
            }
            for (int i = 0; i < 2; i++) {
                Arrays.sort(elapsed[i]);
                String role = i == 0 ? "publish" : "subscribe";
                result.putLong(role + "_p50_ms", elapsed[i][24]);
                result.putLong(role + "_p95_ms", elapsed[i][47]);
            }
            outcome = Activity.RESULT_OK;
        } catch (AssertionError failure) {
            result.putString("failure", failure.getMessage());
        } finally {
            MainActivity.cancel();
            finish(outcome, result);
        }
    }
}
