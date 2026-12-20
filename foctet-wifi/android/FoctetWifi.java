package org.foctet.wifi;

import android.Manifest.permission;
import android.annotation.SuppressLint;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.*;
import android.net.wifi.*;
import android.net.wifi.p2p.*;
import android.os.*;
import android.util.SparseIntArray;
import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;

/** Install once per application. All OS resources belong to one generation. */
@SuppressWarnings("deprecation")
@SuppressLint("MissingPermission")
public final class FoctetWifi {
    private final Context context;
    private final WifiManager wifi;
    private final ConnectivityManager cm;
    private final WifiP2pManager p2p;
    private static final HandlerThread thread = new HandlerThread("foctet-wifi");
    static { thread.start(); }
    private static final Handler queue = new Handler(thread.getLooper());
    private static Job active;

    public FoctetWifi(Context app) {
        context = app.getApplicationContext();
        wifi = context.getSystemService(WifiManager.class);
        cm = context.getSystemService(ConnectivityManager.class);
        p2p = context.getSystemService(WifiP2pManager.class);
    }
    public native void install();
    private static native void event(long key, int code, long op, byte[] data);

    private boolean granted(String name) {
        return context.checkSelfPermission(name) == PackageManager.PERMISSION_GRANTED;
    }
    private boolean allowed() {
        return (Build.VERSION.SDK_INT >= 33 ? granted(permission.NEARBY_WIFI_DEVICES)
            : granted(permission.ACCESS_FINE_LOCATION))
            && (Build.VERSION.SDK_INT < 37 || context.getApplicationInfo().targetSdkVersion < 37
                || granted(permission.ACCESS_LOCAL_NETWORK));
    }
    public void command(long key, int kind, long op, byte[] bytes) {
        queue.post(() -> {
            try {
                if (kind == 0) {
                    long mask = allowed() ? 256 : 512;
                    if (wifi != null) {
                        mask |= 33;
                        if (wifi.isP2pSupported() && p2p != null) mask |= 2;
                        if (Build.VERSION.SDK_INT >= 36 && Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1) mask |= 128;
                    }
                    event(key, 1, mask, null);
                } else if (kind == 1 || kind == 2) {
                    if (active != null) { event(key, -5, 0, null); return; }
                    if (!allowed()) { event(key, -3, 0, null); return; }
                    if (wifi == null) { event(key, -2, 0, null); return; }
                    if (Build.VERSION.SDK_INT < 33 && !context.getSystemService(LocationManager.class).isLocationEnabled()) {
                        event(key, -4, 0, null); return;
                    }
                    active = new Job(key);
                    if (kind == 1) active.host(bytes);
                    else active.join(ByteBuffer.wrap(bytes));
                } else if (active != null && active.key == key) {
                    if (kind == 6) active.stop();
                    else active.transfer(kind, op, bytes);
                }
            } catch (SecurityException e) { event(key, -3, 0, null); }
              catch (Exception e) { event(key, -1, 0, null); }
            finally { if (kind == 2) Arrays.fill(bytes, (byte)0); }
        });
    }
    private static String secret(int length) {
        byte[] b = new byte[length];
        new SecureRandom().nextBytes(b);
        StringBuilder s = new StringBuilder();
        for (byte v : b) s.append(String.format(Locale.ROOT, "%02x", v & 255));
        return s.toString();
    }
    private static String text(ByteBuffer b) {
        byte[] v = new byte[Byte.toUnsignedInt(b.get())];
        b.get(v);
        return new String(v, StandardCharsets.UTF_8);
    }
    private static void text(ByteBuffer b, String s) {
        byte[] v = s.getBytes(StandardCharsets.UTF_8);
        b.put((byte)v.length).put(v);
    }
    private static boolean onLink(InetAddress local, int prefix, InetAddress remote) {
        if (local.equals(remote) || prefix <= 0 || local.getClass() != remote.getClass()) return false;
        byte[] left = local.getAddress(), right = remote.getAddress();
        if (prefix > left.length * 8) return false;
        for (int bit = 0; bit < prefix; bit++)
            if (((left[bit / 8] ^ right[bit / 8]) & (128 >> (bit % 8))) != 0) return false;
        return true;
    }
    private static void close(Closeable c) {
        if (c != null) try { c.close(); } catch (IOException ignored) {}
    }
    private final class Job {
        final long key;
        final ExecutorService io = Executors.newSingleThreadExecutor();
        final Set<InetAddress> before = new HashSet<>();
        WifiManager.LocalOnlyHotspotReservation reservation;
        WifiP2pManager.Channel channel;
        ConnectivityManager.NetworkCallback callback;
        Network network;
        volatile Socket socket;
        ServerSocket listener;
        String groupName;
        boolean creating, stopped, cleanupFailed;
        InetAddress local, target;
        int prefix, port, band;
        Job(long id) { key = id; }
        boolean live() { return this == active && !stopped; }
        void fail(int code) { if (live()) event(key, code, 0, null); }
        void stop() {
            if (stopped) return;
            stopped = true;
            close(listener); close(socket); io.shutdownNow();
            if (callback != null) {
                try { cm.unregisterNetworkCallback(callback); }
                catch (RuntimeException e) { cleanupFailed = true; }
            }
            if (reservation != null) {
                try { reservation.close(); }
                catch (RuntimeException e) { cleanupFailed = true; }
            }
            if (channel == null) { finish(); return; }
            // A service reset may swallow a pending callback. Bound the
            // recovery window and report incomplete cleanup to the owner.
            queue.postDelayed(() -> {
                if (this == active) { cleanupFailed = true; finish(); }
            }, 4500);
            if (!creating) releaseGroup();
        }
        void releaseGroup() {
            if (this != active) return;
            try {
                p2p.requestGroupInfo(channel, group -> {
                    if (this != active) return;
                    if (group != null && group.isGroupOwner() && groupName != null && groupName.equals(group.getNetworkName())) {
                        try {
                            p2p.removeGroup(channel, new WifiP2pManager.ActionListener() {
                                public void onSuccess() { finish(); }
                                public void onFailure(int reason) { cleanupFailed = true; finish(); }
                            });
                        } catch (RuntimeException e) { cleanupFailed = true; finish(); }
                    } else finish();
                });
            } catch (RuntimeException e) { cleanupFailed = true; finish(); }
        }
        void finish() {
            if (this == active) {
                active = null;
                if (channel != null) {
                    try { channel.close(); }
                    catch (RuntimeException e) { cleanupFailed = true; }
                }
                event(key, cleanupFailed ? -13 : 7, 0, null);
            }
        }
        void host(byte[] options) throws Exception {
            for (NetworkInterface iface : Collections.list(NetworkInterface.getNetworkInterfaces()))
                before.addAll(Collections.list(iface.getInetAddresses()));
            if (options[0] == 1) hotspot(options[1], options[2] != 0);
            else if (options[0] == 2 && p2p != null) group(options[1]);
            else fail(-2);
        }
        void hotspot(int requested, boolean custom) {
            WifiManager.LocalOnlyHotspotCallback cb = new WifiManager.LocalOnlyHotspotCallback() {
                @Override public void onStopped() { fail(-12); }
                @Override public void onFailed(int reason) {
                    fail(reason == ERROR_INCOMPATIBLE_MODE ? -7 : reason == ERROR_TETHERING_DISALLOWED ? -3 : reason == ERROR_NO_CHANNEL ? -4 : -8);
                }
                @Override public void onStarted(WifiManager.LocalOnlyHotspotReservation r) {
                    if (!live()) {
                        try { r.close(); } catch (RuntimeException ignored) {}
                        return;
                    }
                    reservation = r;
                    try {
                        String name, pass;
                        if (Build.VERSION.SDK_INT >= 30) {
                            SoftApConfiguration c = r.getSoftApConfiguration();
                            // Transition mode explicitly offers WPA2-Personal as well.
                            // v1 advertises only the WPA2 capability to legacy clients.
                            if (c.isHiddenSsid() || (c.getSecurityType() != SoftApConfiguration.SECURITY_TYPE_WPA2_PSK
                                    && c.getSecurityType() != SoftApConfiguration.SECURITY_TYPE_WPA3_SAE_TRANSITION)) {
                                fail(-2); return;
                            }
                            name = c.getSsid(); pass = c.getPassphrase();
                        } else {
                            WifiConfiguration c = r.getWifiConfiguration();
                            if (c == null || c.hiddenSSID || !c.allowedKeyManagement.get(WifiConfiguration.KeyMgmt.WPA_PSK)) {
                                fail(-2); return;
                            }
                            name = c.SSID; pass = c.preSharedKey;
                        }
                        bind(name, pass, null, null);
                    } catch (RuntimeException e) { fail(-8); }
                }
            };
            if (!custom) { wifi.startLocalOnlyHotspot(cb, queue); return; }
            if (Build.VERSION.SDK_INT < 36 || Build.VERSION.SDK_INT_FULL < Build.VERSION_CODES_FULL.BAKLAVA_1) { fail(-2); return; }
            SoftApConfiguration.Builder config = new SoftApConfiguration.Builder()
                .setWifiSsid(WifiSsid.fromBytes(("FW-" + secret(6)).getBytes(StandardCharsets.UTF_8)))
                .setPassphrase(secret(16), SoftApConfiguration.SECURITY_TYPE_WPA2_PSK);
            if (requested != 0) {
                if (!wifi.is5GHzBandSupported()) { fail(-2); return; }
                SparseIntArray channels = new SparseIntArray();
                channels.put(SoftApConfiguration.BAND_5GHZ, 0);
                config.setChannels(channels);
            }
            wifi.startLocalOnlyHotspotWithConfiguration(config.build(), queue::post, cb);
        }
        void group(int requested) {
            channel = p2p.initialize(context, thread.getLooper(), () -> fail(-12));
            groupName = "DIRECT-FW-" + secret(6);
            WifiP2pConfig.Builder builder = new WifiP2pConfig.Builder().setNetworkName(groupName).setPassphrase(secret(16));
            if (requested != 0) builder.setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_5GHZ);
            p2p.requestGroupInfo(channel, existing -> {
                if (!live()) return;
                if (existing != null) { fail(-7); return; }
                try {
                    creating = true;
                    p2p.createGroup(channel, builder.build(), new WifiP2pManager.ActionListener() {
                        public void onFailure(int reason) {
                            creating = false;
                            if (!live()) releaseGroup(); else fail(reason == WifiP2pManager.BUSY ? -5 : -8);
                        }
                        public void onSuccess() {
                            creating = false;
                            if (!live()) releaseGroup(); else groupReady();
                        }
                    });
                } catch (RuntimeException e) { creating = false; fail(-8); }
            });
        }
        void groupReady() {
            if (!live()) return;
            try {
                p2p.requestGroupInfo(channel, g -> {
                    if (!live()) return;
                    if (g == null) { queue.postDelayed(this::groupReady, 250); return; }
                    if (!g.isGroupOwner() || !groupName.equals(g.getNetworkName())) { fail(-11); return; }
                    int mhz = g.getFrequency();
                    band = mhz >= 4900 && mhz < 5925 ? 5 : mhz >= 2400 && mhz < 2500 ? 2 : 0;
                    try {
                        p2p.requestConnectionInfo(channel, info -> {
                            if (!live()) return;
                            if (!info.groupFormed || !info.isGroupOwner || info.groupOwnerAddress == null) {
                                queue.postDelayed(this::groupReady, 250); return;
                            }
                            bind(groupName, g.getPassphrase(), g.getInterface(), info.groupOwnerAddress);
                        });
                    } catch (RuntimeException e) { fail(-3); }
                });
            } catch (RuntimeException e) { fail(-3); }
        }
        // Exclude existing client, VPN and upstream links. Require a single new
        // broadcast subnet on an up, non-virtual, non-point-to-point interface.
        void bind(String name, String pass, String ifaceName, InetAddress owner) {
            if (!live()) return;
            try {
                if (name == null || pass == null) { fail(-8); return; }
                Set<String> upstream = new HashSet<>();
                for (Network n : cm.getAllNetworks()) {
                    LinkProperties props = cm.getLinkProperties(n);
                    NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                    if (props == null) continue;
                    if (Build.VERSION.SDK_INT >= 35 && caps != null
                            && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_LOCAL_NETWORK)
                            && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                        // Recent Android versions register LOHS itself with
                        // ConnectivityManager. Its network is not an upstream.
                        continue;
                    }
                    upstream.add(props.getInterfaceName());
                }
                for (NetworkInterface iface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                    if (!iface.isUp() || iface.isLoopback() || iface.isPointToPoint()) continue;
                    if (owner == null ? iface.isVirtual() || upstream.contains(iface.getName()) : !iface.getName().equals(ifaceName)) continue;
                    for (InterfaceAddress a : iface.getInterfaceAddresses()) {
                        InetAddress ip = a.getAddress();
                        if (!(ip instanceof Inet4Address) || !ip.isSiteLocalAddress() || a.getBroadcast() == null) continue;
                        if (owner != null ? !owner.equals(ip) : before.contains(ip)) continue;
                        if (local != null) { fail(-11); return; }
                        local = ip; prefix = a.getNetworkPrefixLength();
                    }
                }
                if (local == null) { queue.postDelayed(() -> bind(name, pass, ifaceName, owner), 250); return; }
                listener = new ServerSocket(0, 2, local);
                if (!listener.getInetAddress().equals(local)) { fail(-11); return; }
                ByteBuffer b = ByteBuffer.allocate(512).put((byte)1);
                text(b, name); text(b, pass);
                b.put((byte)1).put(local.getAddress()).putShort((short)listener.getLocalPort());
                event(key, 2, band, Arrays.copyOf(b.array(), b.position()));
                io.execute(() -> {
                    try {
                        Socket candidate = listener.accept();
                        close(listener);
                        if (!local.equals(candidate.getLocalAddress()) || !onLink(local, prefix, candidate.getInetAddress())) {
                            close(candidate); queue.post(() -> fail(-11)); return;
                        }
                        ready(candidate);
                    } catch (IOException e) { queue.post(() -> fail(-12)); }
                });
                monitor(NetworkInterface.getByInetAddress(local));
            } catch (Exception e) { fail(-11); }
        }
        void monitor(NetworkInterface iface) {
            if (!live()) return;
            try {
                NetworkInterface next = NetworkInterface.getByName(iface.getName());
                if (next == null || !next.isUp() || !Collections.list(next.getInetAddresses()).contains(local)) {
                    fail(-12); return;
                }
                queue.postDelayed(() -> monitor(iface), 500);
            } catch (Exception e) { fail(-12); }
        }
        void join(ByteBuffer b) throws Exception {
            b.position(2);
            if (b.get() != 1) { fail(-2); return; }
            String ssid = text(b), pass = text(b);
            int tag = b.get();
            byte[] address = new byte[tag == 1 ? 4 : 16];
            b.get(address); target = InetAddress.getByAddress(address);
            port = Short.toUnsignedInt(b.getShort());
            WifiNetworkSpecifier spec = new WifiNetworkSpecifier.Builder()
                .setSsid(ssid).setWpa2Passphrase(pass).build();
            NetworkRequest request = new NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).setNetworkSpecifier(spec).build();
            callback = new ConnectivityManager.NetworkCallback() {
                @Override public void onUnavailable() { fail(-9); }
                @Override public void onLost(Network n) { if (n.equals(network)) fail(-12); }
                @Override public void onAvailable(Network n) {
                    if (!live()) return;
                    if (network != null && !n.equals(network)) { fail(-12); return; }
                    network = n; event(key, 6, 0, null);
                }
                @Override public void onLinkPropertiesChanged(Network n, LinkProperties lp) {
                    if (!live() || !n.equals(network)) return;
                    try {
                        NetworkInterface iface = NetworkInterface.getByName(lp.getInterfaceName());
                        if (iface == null) { fail(-11); return; }
                        InetAddress dest = target.isLinkLocalAddress() && target instanceof Inet6Address
                            ? Inet6Address.getByAddress(null, target.getAddress(), iface) : target;
                        boolean direct = lp.getRoutes().stream().anyMatch(r -> !r.hasGateway() && r.matches(dest)
                            && r.getDestination().getPrefixLength() > 0);
                        for (LinkAddress a : lp.getLinkAddresses()) {
                            if (!direct || !onLink(a.getAddress(), a.getPrefixLength(), dest)) continue;
                            if (local != null) { if (!local.equals(a.getAddress())) fail(-12); return; }
                            local = a.getAddress();
                            event(key, 3, 0, null);
                            Socket client = n.getSocketFactory().createSocket();
                            socket = client;
                            io.execute(() -> {
                                try {
                                    client.bind(new InetSocketAddress(local, 0));
                                    client.connect(new InetSocketAddress(dest, port), 10000);
                                    if (!client.getLocalAddress().equals(local)) { close(client); queue.post(() -> fail(-11)); return; }
                                    ready(client);
                                } catch (IOException e) { queue.post(() -> fail(-9)); }
                            });
                            return;
                        }
                        if (local != null) fail(-12);
                    } catch (Exception e) { fail(-11); }
                }
            };
            cm.requestNetwork(request, callback, queue);
        }
        void ready(Socket candidate) {
            queue.post(() -> {
                if (!live()) { close(candidate); return; }
                socket = candidate;
                try { candidate.setTcpNoDelay(true); event(key, 4, 0, null); }
                catch (IOException e) { fail(-1); }
            });
        }
        void transfer(int kind, long op, byte[] data) {
            if (!live()) return;
            io.execute(() -> {
                try {
                    if (kind == 4) {
                        byte[] buffer = new byte[65536];
                        int n = socket.getInputStream().read(buffer);
                        event(key, 5, op, n <= 0 ? null : n == buffer.length ? buffer : Arrays.copyOf(buffer, n));
                    } else {
                        socket.getOutputStream().write(data);
                        event(key, 5, op, null);
                    }
                } catch (IOException e) { queue.post(() -> fail(-12)); }
            });
        }
    }
}
