package org.foctet.nan.demo;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.net.wifi.aware.*;
import android.os.Build;
import android.os.Bundle;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;

/** API 37.2 only. Never select a peer, approve pairing or request a network. */
public final class OffloadChecks extends Instrumentation {
    private boolean registration;

    @Override public void onCreate(Bundle options) {
        super.onCreate(options);
        registration = options != null && "true".equals(options.getString("registration"));
        start();
    }

    // A successful registration establishes only that the framework accepted a request.
    private enum Mode { CONTROL, MANUAL, OFFLOAD }

    private String register(WifiAwareManager manager, boolean subscribe, Mode mode)
            throws InterruptedException {
        ArrayBlockingQueue<String> outcome = new ArrayBlockingQueue<>(1);
        class Probe extends AttachCallback {
            WifiAwareSession session;
            boolean done;

            @Override public void onAttachFailed() { outcome.offer("attach_failed"); }
            @Override public void onAttached(WifiAwareSession value) {
                if (done) { value.close(); return; }
                session = value;
                DiscoverySessionCallback events = new DiscoverySessionCallback() {
                    @Override public void onSessionConfigFailed() { outcome.offer("config_failed"); }
                    @Override public void onPublishStarted(PublishDiscoverySession s) {
                        s.close();
                        outcome.offer("registered");
                    }
                    @Override public void onSubscribeStarted(SubscribeDiscoverySession s) {
                        s.close();
                        outcome.offer("registered");
                    }
                    @Override public void onPairingSetupRequestReceived(PeerHandle peer, int id) {
                        // No setup is allowed. Closing the session retires any pending request.
                        session.close();
                        outcome.offer("unexpected_pairing_request");
                    }
                };
                String stage = "builder";
                try {
                    String service = "_foctet-nan._tcp";
                    if (subscribe) {
                        SubscribeConfig.Builder b = new SubscribeConfig.Builder()
                            .setServiceName(service).setSubscribeType(SubscribeConfig.SUBSCRIBE_TYPE_ACTIVE);
                        if (mode == Mode.OFFLOAD) b.setFrameworkOffloadedPairingEnabled(true);
                        if (mode == Mode.MANUAL) b.setPairingConfig(config(true));
                        SubscribeConfig request = b.build();
                        stage = "session";
                        session.subscribe(request, events, null);
                    } else {
                        PublishConfig.Builder b = new PublishConfig.Builder()
                            .setServiceName(service).setPublishType(PublishConfig.PUBLISH_TYPE_SOLICITED);
                        if (mode == Mode.OFFLOAD) b.setFrameworkOffloadedPairingEnabled(true);
                        if (mode == Mode.MANUAL) b.setPairingConfig(config(false));
                        PublishConfig request = b.build();
                        stage = "session";
                        session.publish(request, events, null);
                    }
                } catch (IllegalArgumentException e) {
                    outcome.offer(stage + "_rejected");
                } catch (UnsupportedOperationException e) {
                    outcome.offer("unsupported");
                } catch (SecurityException e) {
                    outcome.offer("permission_denied");
                }
            }
        }
        Probe probe = new Probe();
        try {
            manager.attach(probe, null);
            String state = outcome.poll(8, TimeUnit.SECONDS);
            return state == null ? "timeout" : state;
        } finally {
            runOnMainSync(() -> {
                probe.done = true;
                if (probe.session != null) probe.session.close();
            });
        }
    }

    private static AwarePairingConfig config(boolean subscribe) {
        return new AwarePairingConfig.Builder().setPairingSetupEnabled(true)
            .setPairingCacheEnabled(true).setPairingVerificationEnabled(true)
            .setBootstrappingMethods(subscribe ? AwarePairingConfig.PAIRING_BOOTSTRAPPING_PIN_CODE_KEYPAD
                : AwarePairingConfig.PAIRING_BOOTSTRAPPING_PIN_CODE_DISPLAY)
            .setSupportedCipherSuites(Characteristics.WIFI_AWARE_CIPHER_SUITE_NCS_PK_PASN_128).build();
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        int outcome = Activity.RESULT_CANCELED;
        try {
            if (Build.VERSION.SDK_INT < 37 ||
                    Build.VERSION.SDK_INT_FULL < Build.VERSION_CODES_FULL.CINNAMON_BUN_2) {
                result.putString("failure", "Requires Android 37.2");
                return;
            }
            WifiAwareManager manager = getTargetContext().getSystemService(WifiAwareManager.class);
            if (manager == null || !manager.isAvailable()) {
                result.putString("failure", "Wi-Fi Aware unavailable");
                return;
            }
            Characteristics c = manager.getCharacteristics();
            if (c == null) {
                result.putString("failure", "Missing characteristics");
                return;
            }
            int methods = c.getSupportedOffloadBootstrappingMethods();
            result.putInt("sdk_full", Build.VERSION.SDK_INT_FULL);
            result.putBoolean("aware_pairing", c.isAwarePairingSupported());
            result.putInt("pairing_ciphers", c.getSupportedPairingCipherSuites());
            result.putBoolean("pasn128", (c.getSupportedPairingCipherSuites()
                & Characteristics.WIFI_AWARE_CIPHER_SUITE_NCS_PK_PASN_128) != 0);
            result.putInt("data_ciphers", c.getSupportedCipherSuites());
            result.putInt("offload_methods", methods);
            result.putBoolean("offload_display", (methods
                & AwarePairingConfig.PAIRING_BOOTSTRAPPING_PIN_CODE_DISPLAY) != 0);
            result.putBoolean("offload_keypad", (methods
                & AwarePairingConfig.PAIRING_BOOTSTRAPPING_PIN_CODE_KEYPAD) != 0);
            if (registration) {
                startActivitySync(new Intent(getTargetContext(), MainActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                for (Mode mode : Mode.values()) {
                    String prefix = mode.name().toLowerCase(java.util.Locale.ROOT);
                    result.putString(prefix + "_publish", register(manager, false, mode));
                    result.putString(prefix + "_subscribe", register(manager, true, mode));
                }
                if (!"registered".equals(result.getString("control_publish")) ||
                        !"registered".equals(result.getString("control_subscribe"))) {
                    result.putString("failure", "Control registration failed");
                    return;
                }
            }
            outcome = Activity.RESULT_OK;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            result.putString("failure", "Interrupted");
        } catch (SecurityException e) {
            result.putString("failure", "Permission denied");
        } catch (UnsupportedOperationException e) {
            result.putString("failure", "Framework offload unavailable");
        } finally {
            finish(outcome, result);
        }
    }
}
