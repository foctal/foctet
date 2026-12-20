package org.foctet.nan;

import android.Manifest;
import android.annotation.TargetApi;
import android.content.*;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.*;
import android.net.wifi.aware.*;
import android.os.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;

/** Install one application-scoped host. All radio state is serialized on the main looper. */
public final class FoctetNan {
    private final Context context;
    private final Handler main = new Handler(Looper.getMainLooper());
    private Trial current;
    private String secret;
    private String displayPin;
    private Consumer<Consumer<String>> prompt;
    private boolean pairing;
    public FoctetNan(Context context) { this.context = context.getApplicationContext(); }
    public native void install();
    private static native void event(long key, int code, long operation, byte[] bytes);

    /** Called on the main thread for one user-approved trial. Null PSK selects pairing-only diagnostics. */
    public void prepare(String freshPsk, boolean pair, String publisherPin, Consumer<Consumer<String>> askPin) {
        secret = freshPsk;
        pairing = pair;
        displayPin = publisherPin;
        prompt = askPin;
    }
    public void clear() { prepare(null, false, null, null); }

    public int probe() {
        try { return checkCapabilities(); }
        catch (SecurityException e) { return -3; }
        catch (RuntimeException e) { return -13; }
    }
    private int checkCapabilities() {
        if (!context.getPackageManager().hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE)) return -2;
        String permission = Build.VERSION.SDK_INT >= 33 && context.getApplicationInfo().targetSdkVersion >= 33
            ? Manifest.permission.NEARBY_WIFI_DEVICES : Manifest.permission.ACCESS_FINE_LOCATION;
        if (context.checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) return -3;
        if (permission.equals(Manifest.permission.ACCESS_FINE_LOCATION)
            && !context.getSystemService(LocationManager.class).isLocationEnabled()) return -4;
        WifiAwareManager manager = context.getSystemService(WifiAwareManager.class);
        if (manager == null || !manager.isAvailable()) return -4;
        Characteristics c = manager.getCharacteristics();
        if (c == null) return -13;
        int bits = 11;
        if (Build.VERSION.SDK_INT >= 31 && (c.getSupportedCipherSuites()
            & Characteristics.WIFI_AWARE_CIPHER_SUITE_NCS_SK_128) == 0) bits &= ~8;
        if (Build.VERSION.SDK_INT >= 37 && Paired.supported(c)) bits |= 4;
        if (Build.VERSION.SDK_INT >= 31) {
            AwareResources r = manager.getAvailableAwareResources();
            if (r == null || r.getAvailableDataPathsCount() == 0) return -5;
            if (r.getAvailablePublishSessionsCount() == 0) bits &= ~1;
            if (r.getAvailableSubscribeSessionsCount() == 0) bits &= ~2;
        }
        return bits;
    }

    private void command(long key, int kind, long op, byte[] data) {
        main.post(() -> {
            try {
                if (kind <= 2) {
                    int bits = probe();
                    if (bits < 0) { event(key, bits, 0, null); return; }
                    if (kind == 0) { event(key, 1, bits, null); return; }
                    if (current != null || (bits & kind) == 0) { event(key, -5, 0, null); return; }
                    if (pairing && (bits & 4) == 0) { event(key, -8, 0, null); return; }
                    if (secret != null && (bits & 8) == 0) { event(key, -14, 0, null); return; }
                    if (!pairing && secret == null) { event(key, -6, 0, null); return; }
                    Trial t = new Trial(key, kind == 2, data);
                    clear();
                    current = t;
                    t.start();
                } else if (current != null && current.key == key) {
                    if (kind == 6) current.stop();
                    else if (kind == 3) current.select();
                    else current.transfer(kind, op, data);
                }
            } catch (SecurityException e) { event(key, -3, 0, null); }
              catch (RuntimeException e) { event(key, -13, 0, null); }
        });
    }

    private final class Trial {
        final long key;
        final boolean client, paired = pairing;
        final String service;
        final int port = 49152 + new SecureRandom().nextInt(16384);
        String psk = secret, pin = displayPin;
        Consumer<Consumer<String>> ask = prompt;
        final WifiAwareManager aware = context.getSystemService(WifiAwareManager.class);
        final ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        final ExecutorService worker = Executors.newSingleThreadExecutor();
        WifiAwareSession attach;
        DiscoverySession discovery;
        PeerHandle peer;
        ConnectivityManager.NetworkCallback callback;
        boolean watching, requested, connecting, selected, verified, verifying;
        volatile boolean stopped;
        volatile ServerSocket server;
        volatile Socket socket;

        Trial(long key, boolean client, byte[] service) {
            this.key = key;
            this.client = client;
            this.service = new String(service, StandardCharsets.US_ASCII);
        }
        void signal(int code) { if (!stopped) event(key, code, 0, null); }
        void safe(Runnable work) {
            if (stopped) return;
            try { work.run(); }
            catch (SecurityException e) { signal(-3); }
            catch (RuntimeException e) { signal(-13); }
        }
        final BroadcastReceiver radio = new BroadcastReceiver() {
            public void onReceive(Context c, Intent i) { safe(() -> { if (!aware.isAvailable()) signal(-4); }); }
        };
        void start() {
            if (paired) signal(6);
            int max = aware.getCharacteristics().getMaxServiceNameLength();
            if (max > 0 && service.length() > max) { signal(-10); return; }
            IntentFilter filter = new IntentFilter(WifiAwareManager.ACTION_WIFI_AWARE_STATE_CHANGED);
            if (Build.VERSION.SDK_INT >= 33) context.registerReceiver(radio, filter, Context.RECEIVER_NOT_EXPORTED);
            else context.registerReceiver(radio, filter);
            watching = true;
            aware.attach(new AttachCallback() {
                public void onAttachFailed() { signal(-5); }
                public void onAwareSessionTerminated() { signal(-12); }
                public void onAttached(WifiAwareSession session) {
                    if (stopped) { session.close(); return; }
                    attach = session;
                    try {
                        if (paired && Build.VERSION.SDK_INT >= 37) new Paired(Trial.this).start();
                        else if (client) session.subscribe(new SubscribeConfig.Builder().setServiceName(service).build(), new Events(), main);
                        else session.publish(new PublishConfig.Builder().setServiceName(service).build(), new Events(), main);
                    } catch (SecurityException e) { signal(-3); }
                      catch (RuntimeException e) { signal(-13); }
                }
            }, main);
        }
        void found(PeerHandle candidate) {
            if (stopped || peer != null) return;
            peer = candidate;
            event(key, 2, 1, null);
        }
        class Events extends DiscoverySessionCallback {
            void started(DiscoverySession session) {
                if (stopped || discovery != null) { session.close(); return; }
                discovery = session;
                signal(8);
            }
            public void onPublishStarted(PublishDiscoverySession s) { started(s); }
            public void onSubscribeStarted(SubscribeDiscoverySession s) { started(s); }
            public void onSessionConfigFailed() { signal(-10); }
            public void onSessionTerminated() { signal(-12); }
            public void onServiceLost(PeerHandle p, int reason) { if (p.equals(peer) && !connecting) signal(-11); }
            public void onServiceDiscovered(PeerHandle p, byte[] info, List<byte[]> filter) {
                if (client && !paired) found(p);
            }
            public void onMessageReceived(PeerHandle p, byte[] bytes) {
                if (paired || bytes == null || bytes.length != 1) return;
                if (!client && bytes[0] == 1) found(p);
                if (client && bytes[0] == 2 && selected && p.equals(peer)) safe(() -> request());
            }
            public void onMessageSendFailed(int id) { signal(-13); }
        }
        void select() {
            selected = true;
            if (paired && Build.VERSION.SDK_INT >= 37) {
                if (verified) Paired.connectedPair(this);
                // A cached alias triggers OS verification automatically. For a new
                // pairing request the SDK expects the peer's advertised method.
                else if (client && !verifying) Paired.bootstrap(this);
            } else if (client) discovery.sendMessage(peer, 1, new byte[]{1});
            else request();
        }
        void request() {
            if (requested) return;
            WifiAwareNetworkSpecifier.Builder builder = new WifiAwareNetworkSpecifier.Builder(discovery, peer).setPskPassphrase(psk);
            if (!client) builder.setPort(port).setTransportProtocol(6);
            NetworkRequest request = new NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
                .setNetworkSpecifier(builder.build()).build();
            callback = new ConnectivityManager.NetworkCallback() {
                public void onUnavailable() { signal(-13); }
                public void onLost(Network n) { signal(-12); }
                public void onCapabilitiesChanged(Network n, NetworkCapabilities caps) {
                    if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
                        || !(caps.getTransportInfo() instanceof WifiAwareNetworkInfo info)) { signal(-13); return; }
                    open(n, info);
                }
            };
            connectivity.requestNetwork(request, callback, main);
            requested = true;
            if (!client) discovery.sendMessage(peer, 2, new byte[]{2});
        }

        void open(Network network, WifiAwareNetworkInfo info) {
            if (stopped || connecting) return;
            Inet6Address remote = info.getPeerIpv6Addr();
            int target = client ? info.getPort() : port;
            if (remote == null || !remote.isLinkLocalAddress() || remote.getScopeId() == 0
                || target < 1 || target > 65535 || (client && info.getTransportProtocol() != 6)) { signal(-13); return; }
            connecting = true;
            signal(3);
            worker.execute(() -> {
                try {
                    NetworkInterface nic = NetworkInterface.getByIndex(remote.getScopeId());
                    if (nic == null) throw new IOException();
                    if (network != null) {
                        LinkProperties props = connectivity.getLinkProperties(network);
                        if (props == null || !nic.getName().equals(props.getInterfaceName())) throw new IOException();
                    }
                    Inet6Address local = null;
                    for (InetAddress a : Collections.list(nic.getInetAddresses())) {
                        if (a instanceof Inet6Address v && v.isLinkLocalAddress() && v.getScopeId() == nic.getIndex()) local = v;
                    }
                    if (local == null) throw new IOException();
                    if (client) {
                        long deadline = SystemClock.elapsedRealtime() + 9500;
                        while (!stopped) {
                            Socket s = network == null ? new Socket() : network.getSocketFactory().createSocket();
                            socket = s;
                            if (stopped) { s.close(); return; }
                            try {
                                s.bind(new InetSocketAddress(local, 0));
                                s.connect(new InetSocketAddress(remote, target), 3000);
                                break;
                            } catch (ConnectException refused) {
                                s.close();
                                if (SystemClock.elapsedRealtime() >= deadline) throw refused;
                                Thread.sleep(80);
                            }
                        }
                    } else {
                        try (ServerSocket listener = new ServerSocket()) {
                            server = listener;
                            if (stopped) return;
                            listener.bind(new InetSocketAddress(local, target), 1);
                            while (!stopped) {
                                Socket s = listener.accept();
                                if (remote.equals(s.getInetAddress()) && local.equals(s.getLocalAddress())
                                    && ((Inet6Address)s.getInetAddress()).getScopeId() == nic.getIndex()) {
                                    socket = s;
                                    break;
                                }
                                s.close();
                            }
                        }
                    }
                    if (stopped) { close(socket); return; }
                    socket.setTcpNoDelay(true);
                    signal(4);
                } catch (SecurityException e) { signal(-3); }
                  catch (Exception e) { signal(-13); }
            });
        }
        void transfer(int kind, long op, byte[] bytes) {
            worker.execute(() -> {
                try {
                    if (stopped || socket == null) return;
                    if (kind == 4) {
                        byte[] block = new byte[65536];
                        int n = socket.getInputStream().read(block);
                        event(key, 5, op, n == block.length ? block : Arrays.copyOf(block, Math.max(0, n)));
                    } else {
                        OutputStream out = socket.getOutputStream();
                        out.write(bytes);
                        out.flush();
                        event(key, 5, op, null);
                    }
                } catch (IOException | RuntimeException e) { signal(-12); }
            });
        }
        void stop() {
            if (stopped) return;
            stopped = true;
            current = null;
            psk = pin = null;
            ask = null;
            close(server);
            close(socket);
            worker.shutdownNow();
            if (watching) ignore(() -> context.unregisterReceiver(radio));
            if (callback != null) ignore(() -> connectivity.unregisterNetworkCallback(callback));
            if (paired && requested && Build.VERSION.SDK_INT >= 37) ignore(() -> Paired.release(this));
            if (discovery != null) ignore(discovery::close);
            if (attach != null) ignore(attach::close);
        }
    }
    private static void close(Closeable s) { try { if (s != null) s.close(); } catch (IOException ignored) {} }
    private static void ignore(Runnable work) { try { work.run(); } catch (RuntimeException ignored) {} }

    @TargetApi(37)
    private static final class Paired extends Trial.Events {
        final Trial t;
        boolean prompted;
        final String alias = UUID.randomUUID().toString();
        static final int SUITE = Characteristics.WIFI_AWARE_CIPHER_SUITE_NCS_PK_PASN_128;
        static final int SK = Characteristics.WIFI_AWARE_CIPHER_SUITE_NCS_SK_128;
        static final int DISPLAY = AwarePairingConfig.PAIRING_BOOTSTRAPPING_PIN_CODE_DISPLAY;
        static final int KEYPAD = AwarePairingConfig.PAIRING_BOOTSTRAPPING_PIN_CODE_KEYPAD;
        Paired(Trial t) { t.super(); this.t = t; }
        static void bootstrap(Trial t) {
            t.discovery.initiateBootstrappingRequest(t.peer, DISPLAY);
        }
        static boolean supported(Characteristics c) {
            return c.isAwarePairingSupported() && (c.getSupportedPairingCipherSuites() & SUITE) != 0;
        }
        void start() {
            AwarePairingConfig cfg = new AwarePairingConfig.Builder().setPairingCacheEnabled(true)
                .setPairingSetupEnabled(true).setPairingVerificationEnabled(true)
                .setBootstrappingMethods(t.client ? KEYPAD : DISPLAY).setSupportedCipherSuites(SUITE).build();
            try {
                if (t.client) {
                    SubscribeConfig.Builder builder = new SubscribeConfig.Builder()
                        .setServiceName(t.service).setPairingConfig(cfg);
                    if (t.psk == null) builder.setSubscribeType(SubscribeConfig.SUBSCRIBE_TYPE_ACTIVE);
                    t.attach.subscribe(builder.build(), this, null);
                } else {
                    PublishConfig.Builder builder = new PublishConfig.Builder()
                        .setServiceName(t.service).setPairingConfig(cfg);
                    if (t.psk == null) builder.setPublishType(PublishConfig.PUBLISH_TYPE_SOLICITED);
                    t.attach.publish(builder.build(), this, null);
                }
            } catch (SecurityException e) { t.signal(-3); }
              catch (IllegalArgumentException | UnsupportedOperationException e) { t.signal(-8); }
        }
        @Override public void onSessionConfigFailed() { t.signal(-8); }
        public void onServiceDiscovered(ServiceDiscoveryInfo info) {
            if (t.peer != null || !t.client) return;
            AwarePairingConfig c = info.getPairingConfig();
            if (info.getPairedAlias() == null && (c == null || !c.isPairingSetupEnabled()
                || (c.getBootstrappingMethods() & DISPLAY) == 0 || (c.getSupportedCipherSuites() & SUITE) == 0)) {
                t.signal(-8); return;
            }
            t.verifying = info.getPairedAlias() != null;
            t.found(info.getPeerHandle());
        }
        public void onBootstrappingFailed(PeerHandle p) { if (p.equals(t.peer)) t.signal(-8); }
        public void onBootstrappingSucceeded(PeerHandle p, int method, byte[] message) {
            onBootstrappingSucceeded(p, method);
        }
        public void onBootstrappingSucceeded(PeerHandle p, int method) {
            if (t.stopped) return;
            if (!t.client) {
                if (method == DISPLAY || method == KEYPAD) t.found(p);
                else t.signal(-8);
                return;
            }
            if (!p.equals(t.peer)) return;
            if (prompted) return;
            prompted = true;
            if ((method != DISPLAY && method != KEYPAD) || t.ask == null) { t.signal(-8); return; }
            t.safe(() -> t.ask.accept(password -> t.safe(() -> {
                if (password == null || !password.matches("[0-9]{6}")) { t.signal(-7); return; }
                t.discovery.initiatePairingRequest(p, alias, SUITE, password);
            })));
        }
        public void onPairingSetupRequestReceived(PeerHandle p, int id) {
            t.safe(() -> {
                if (t.client || (t.peer != null && !p.equals(t.peer)) || t.pin == null || t.verified) { t.discovery.rejectPairingRequest(id, p); return; }
                t.found(p);
                t.discovery.acceptPairingRequest(id, p, alias, SUITE, t.pin);
                t.pin = null;
            });
        }
        public void onPairingSetupFailed(PeerHandle p) { if (p.equals(t.peer)) t.signal(-7); }
        public void onPairingVerificationFailed(PeerHandle p) { if (p.equals(t.peer)) t.signal(-7); }
        public void onPairingVerificationSucceed(PeerHandle p, String name) { onPairingSetupSucceeded(p, name); }
        public void onPairingSetupSucceeded(PeerHandle p, String name) {
            t.found(p);
            if (!p.equals(t.peer) || t.stopped || t.verified) return;
            t.verified = true;
            t.signal(7);
            if (t.selected) t.safe(() -> connectedPair(t));
        }
        static void connectedPair(Trial t) {
            // The SDK has no PASN-to-protected-NDP key selector. Never request an open link.
            if (t.psk == null || (t.aware.getCharacteristics().getSupportedCipherSuites() & SK) == 0) {
                t.signal(-14); return;
            }
            if (t.client && !t.requested) {
                t.requested = ((SubscribeDiscoverySession)t.discovery).initiateDataPathRequest(t.peer, request(t));
                if (!t.requested) t.signal(-13);
            }
        }
        static AwareDataPathRequest request(Trial t) {
            AwareDataPathRequest.Builder b = new AwareDataPathRequest.Builder().setDataPathSecurityConfig(
                new WifiAwareDataPathSecurityConfig.Builder(SK).setPskPassphrase(t.psk).build());
            if (!t.client) b.setPort(t.port).setTransportProtocol(6);
            return b.build();
        }
        public void onDataPathRequestReceived(PeerHandle p) {
            t.safe(() -> {
                PublishDiscoverySession pub = (PublishDiscoverySession)t.discovery;
                if (!p.equals(t.peer) || !t.verified || t.psk == null || t.requested) { pub.rejectDataPathRequest(p); return; }
                t.requested = pub.acceptDataPathRequest(p, request(t));
                if (!t.requested) t.signal(-13);
            });
        }
        public void onDataPathConnected(PeerHandle p, WifiAwareNetworkInfo info) {
            if (p.equals(t.peer) && t.requested && t.verified) t.open(null, info);
        }
        public void onDataPathDisconnected(PeerHandle p) { if (p.equals(t.peer)) t.signal(-12); }
        public void onDataPathRequestFailed(PeerHandle p, int code) { if (p.equals(t.peer)) t.signal(-13); }
        static void release(Trial t) { t.discovery.releaseDataPath(t.peer); }
    }
}
