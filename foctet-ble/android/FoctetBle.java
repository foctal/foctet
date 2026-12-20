package org.foctet.ble;

import android.bluetooth.*;
import android.bluetooth.le.*;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.os.ParcelUuid;
import java.util.Collections;
import java.util.HashMap;
import java.util.UUID;

/** Foreground bridge. Install after loading the host library and granting permissions. */
@SuppressWarnings("deprecation")
public final class FoctetBle {
    private final Context context;
    private long key;
    private UUID service, up, down;
    private BluetoothLeScanner scanner;
    private BluetoothLeAdvertiser advertiser;
    private volatile BluetoothGatt client;
    private volatile BluetoothGattServer server;
    private volatile BluetoothGattCharacteristic read, write;
    private long operation;
    private boolean writing;
    private volatile int clientMtu = 23;
    private boolean negotiating;
    private boolean highPriority;
    // Accessed under the server callback monitor. Never share an MTU across peers.
    private final HashMap<BluetoothDevice, Integer> serverMtus = new HashMap<>();
    private boolean observingRadio;
    private final BroadcastReceiver radio = new BroadcastReceiver() {
        @Override public void onReceive(Context ignored, Intent intent) {
            if (!stopped && BluetoothAdapter.ACTION_STATE_CHANGED.equals(intent.getAction())
                    && intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
                    != BluetoothAdapter.STATE_ON) state(key, 2);
        }
    };
    private volatile boolean stopped;
    private volatile BluetoothDevice owner;

    public FoctetBle(Context context) { this.context = context.getApplicationContext(); }
    public native void install();
    private static native void state(long key, int code);
    private static native void found(long key, byte[] device, int rssi);
    private static native void complete(long key, long operation, byte[] value);
    private static native byte[] requestWithMtu(long key, byte[] device, byte[] value, int mtu);
    private static native boolean capacity(long key, int mtu, boolean ready);

    private static byte[] token(BluetoothDevice device) {
        byte[] id = new byte[16];
        String[] parts = device.getAddress().split(":");
        for (int i = 0; i < 6; i++) id[i] = (byte)Integer.parseInt(parts[i], 16);
        return id;
    }

    private FoctetBle start(long key, int mode, byte[] device, String service, String up, String down) {
        FoctetBle job = new FoctetBle(context);
        job.key = key;
        job.service = UUID.fromString(service);
        job.up = UUID.fromString(up);
        job.down = UUID.fromString(down);
        try { job.open(mode, device); }
        catch (SecurityException denied) { state(key, 1); }
        catch (RuntimeException failure) { state(key, 4); }
        return job;
    }

    private void requirePermission(String permission) {
        if (context.checkSelfPermission(permission) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            throw new SecurityException();
        }
    }

    private void open(int mode, byte[] device) throws SecurityException {
        if (Build.VERSION.SDK_INT >= 31) {
            requirePermission(android.Manifest.permission.BLUETOOTH_CONNECT);
            if (mode == 1) requirePermission(android.Manifest.permission.BLUETOOTH_SCAN);
            if (mode == 2) requirePermission(android.Manifest.permission.BLUETOOTH_ADVERTISE);
        }
        BluetoothManager manager = context.getSystemService(BluetoothManager.class);
        BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
        if (mode != 0) {
            // ACTION_STATE_CHANGED is a protected system broadcast.
            context.registerReceiver(radio, new IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED));
            observingRadio = true;
        }
        if (adapter == null || !adapter.isEnabled()) { state(key, 2); return; }
        if (mode == 1) {
            scanner = adapter.getBluetoothLeScanner();
            if (scanner == null) { state(key, 3); return; }
            ScanFilter filter = new ScanFilter.Builder().setServiceUuid(new ParcelUuid(service)).build();
            scanner.startScan(Collections.singletonList(filter), new ScanSettings.Builder().build(), scan);
        } else if (mode == 2) {
            advertiser = adapter.getBluetoothLeAdvertiser();
            if (advertiser == null) { state(key, 3); return; }
            server = manager.openGattServer(context, local);
            BluetoothGattService s = new BluetoothGattService(service, BluetoothGattService.SERVICE_TYPE_PRIMARY);
            s.addCharacteristic(new BluetoothGattCharacteristic(up, BluetoothGattCharacteristic.PROPERTY_WRITE,
                    BluetoothGattCharacteristic.PERMISSION_WRITE));
            s.addCharacteristic(new BluetoothGattCharacteristic(down, BluetoothGattCharacteristic.PROPERTY_READ,
                    BluetoothGattCharacteristic.PERMISSION_READ));
            if (server == null || !server.addService(s)) state(key, 3);
            return;
        } else if (mode == 3) {
            BluetoothDevice peer = adapter.getRemoteDevice(java.util.Arrays.copyOf(device, 6));
            client = peer.connectGatt(context, false, remote, BluetoothDevice.TRANSPORT_LE);
            if (client == null) state(key, 4);
            return;
        }
        state(key, 0);
    }

    private final ScanCallback scan = new ScanCallback() {
        public void onScanResult(int type, ScanResult result) {
            if (stopped) return;
            try { found(key, token(result.getDevice()), result.getRssi()); }
            catch (SecurityException denied) { state(key, 1); }
            catch (RuntimeException failure) { state(key, 4); }
        }
        public void onScanFailed(int error) { state(key, 4); }
    };
    private final AdvertiseCallback advertise = new AdvertiseCallback() {
        public void onStartSuccess(AdvertiseSettings settings) { state(key, 0); }
        public void onStartFailure(int error) { state(key, 3); }
    };
    private final BluetoothGattServerCallback local = new BluetoothGattServerCallback() {
        public synchronized void onServiceAdded(int status, BluetoothGattService s) {
            if (stopped) return;
            if (status != BluetoothGatt.GATT_SUCCESS) { state(key, 3); return; }
            try {
                advertiser.startAdvertising(new AdvertiseSettings.Builder().setConnectable(true).build(),
                        new AdvertiseData.Builder().addServiceUuid(new ParcelUuid(service)).build(), advertise);
            } catch (SecurityException denied) { state(key, 1); }
            catch (RuntimeException failure) { state(key, 4); }
        }
        public synchronized void onConnectionStateChange(BluetoothDevice device, int status, int next) {
            if (next == BluetoothProfile.STATE_DISCONNECTED) {
                serverMtus.remove(device);
                if (!stopped && device.equals(owner)) state(key, 5);
            }
        }
        @Override public synchronized void onMtuChanged(BluetoothDevice device, int mtu) {
            if (stopped || (owner != null && !device.equals(owner))) return;
            if (device.equals(owner)) capacity(key, mtu, false);
            if (device.equals(owner) || serverMtus.size() < 16 || serverMtus.containsKey(device)) {
                serverMtus.put(device, mtu);
            }
        }
        public void onCharacteristicReadRequest(BluetoothDevice device, int id, int offset,
                                                BluetoothGattCharacteristic characteristic) {
            respond(device, id, offset == 0 && down.equals(characteristic.getUuid()), null);
        }
        public void onCharacteristicWriteRequest(BluetoothDevice device, int id, BluetoothGattCharacteristic characteristic,
                                                  boolean prepare, boolean response, int offset, byte[] data) {
            if (response) respond(device, id, !prepare && offset == 0 && up.equals(characteristic.getUuid())
                    && data != null && data.length <= 244, data);
        }
        public void onExecuteWrite(BluetoothDevice device, int id, boolean execute) {
            respond(device, id, false, null);
        }
        private synchronized void respond(BluetoothDevice device, int id, boolean valid, byte[] data) {
            if (stopped) return;
            try {
                Integer mtu = serverMtus.get(device);
                byte[] result = valid ? requestWithMtu(key, token(device), data, mtu == null ? 23 : mtu) : null;
                if (result != null && owner == null) {
                    owner = device;
                    advertiser.stopAdvertising(advertise);
                }
                if (!server.sendResponse(device, id, result == null ? BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED
                        : BluetoothGatt.GATT_SUCCESS, 0, result) && device.equals(owner)) state(key, 4);
            } catch (SecurityException denied) { state(key, 1); }
            catch (RuntimeException failure) { state(key, 4); }
        }
    };

    private final BluetoothGattCallback remote = new BluetoothGattCallback() {
        public void onConnectionStateChange(BluetoothGatt gatt, int status, int next) {
            if (stopped) return;
            if (next == BluetoothProfile.STATE_DISCONNECTED) { state(key, 5); return; }
            try {
                if (status != BluetoothGatt.GATT_SUCCESS || next != BluetoothProfile.STATE_CONNECTED
                        || !gatt.discoverServices()) state(key, 4);
            } catch (SecurityException denied) { state(key, 1); }
            catch (RuntimeException failure) { state(key, 4); }
        }
        public void onServiceChanged(BluetoothGatt gatt) {
            if (!stopped) state(key, 6);
        }
        public void onServicesDiscovered(BluetoothGatt gatt, int status) {
            if (stopped) return;
            if (status != BluetoothGatt.GATT_SUCCESS) { state(key, 4); return; }
            try {
                BluetoothGattService match = null;
                for (BluetoothGattService s : gatt.getServices()) {
                    if (!service.equals(s.getUuid())) continue;
                    if (match != null || s.getType() != BluetoothGattService.SERVICE_TYPE_PRIMARY) {
                        state(key, 6);
                        return;
                    }
                    match = s;
                }
                if (match == null) { state(key, 6); return; }
                for (BluetoothGattCharacteristic c : match.getCharacteristics()) {
                    if (down.equals(c.getUuid())) {
                        if (read != null || (c.getProperties() & BluetoothGattCharacteristic.PROPERTY_READ) == 0) {
                            state(key, 6);
                            return;
                        }
                        read = c;
                    } else if (up.equals(c.getUuid())) {
                        if (write != null || (c.getProperties() & BluetoothGattCharacteristic.PROPERTY_WRITE) == 0) {
                            state(key, 6);
                            return;
                        }
                        write = c;
                    }
                }
                if (read == null || write == null) { state(key, 6); return; }
                // Finish discovery before issuing another ATT procedure. Only the
                // callback's result is evidence of the negotiated connection MTU.
                synchronized (FoctetBle.this) {
                    if (stopped) return;
                    try {
                        highPriority = gatt.requestConnectionPriority(BluetoothGatt.CONNECTION_PRIORITY_HIGH);
                    } catch (SecurityException denied) { throw denied; }
                    catch (RuntimeException unsupported) { highPriority = false; }
                    negotiating = true;
                    boolean requested;
                    try { requested = gatt.requestMtu(247); }
                    catch (SecurityException denied) { throw denied; }
                    catch (RuntimeException unsupported) { requested = false; }
                    if (!requested) {
                        negotiating = false;
                        capacity(key, clientMtu, true);
                    }
                }
            } catch (SecurityException denied) { state(key, 1); }
            catch (RuntimeException failure) { state(key, 4); }
        }
        @Override public void onMtuChanged(BluetoothGatt gatt, int mtu, int status) {
            synchronized (FoctetBle.this) {
                if (stopped || gatt != client) return;
                clientMtu = status == BluetoothGatt.GATT_SUCCESS ? mtu : 23;
                boolean ready = negotiating;
                negotiating = false;
                capacity(key, clientMtu, ready);
            }
        }
        public void onCharacteristicRead(BluetoothGatt g, BluetoothGattCharacteristic c, int status) {
            finish(g, c, false, status, c.getValue());
        }
        public void onCharacteristicRead(BluetoothGatt g, BluetoothGattCharacteristic c, byte[] value, int status) {
            finish(g, c, false, status, value);
        }
        public void onCharacteristicWrite(BluetoothGatt g, BluetoothGattCharacteristic c, int status) {
            finish(g, c, true, status, new byte[0]);
        }
    };

    private synchronized void finish(BluetoothGatt g, BluetoothGattCharacteristic c,
                                     boolean isWrite, int status, byte[] value) {
        if (stopped || operation == 0 || g != client) return;
        long id = operation;
        operation = 0;
        if (writing == isWrite && c == (isWrite ? write : read)
                && status == BluetoothGatt.GATT_SUCCESS && value != null) complete(key, id, value);
        else state(key, 4);
    }

    private void submit(long id, byte[] bytes) {
        synchronized (this) {
            if (stopped || operation != 0) { state(key, 4); return; }
            if (!capacity(key, clientMtu, false)) return;
            operation = id;
            writing = bytes != null;
        }
        try {
            boolean accepted;
            if (bytes == null) accepted = client.readCharacteristic(read);
            else if (Build.VERSION.SDK_INT >= 33) {
                accepted = client.writeCharacteristic(write, bytes, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT)
                        == BluetoothStatusCodes.SUCCESS;
            } else {
                write.setWriteType(BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT);
                accepted = write.setValue(bytes) && client.writeCharacteristic(write);
            }
            if (!accepted) state(key, 4);
        } catch (SecurityException denied) { state(key, 1); }
        catch (RuntimeException failure) { state(key, 4); }
    }

    // A revoked permission may prevent one cleanup call. Still release all other resources.
    private void stop() {
        stopped = true;
        try { if (scanner != null) scanner.stopScan(scan); }
        catch (SecurityException ignored) {}
        catch (RuntimeException ignored) {}
        try { if (observingRadio) context.unregisterReceiver(radio); }
        catch (SecurityException ignored) {}
        catch (RuntimeException ignored) {}
        // Drain a final sendResponse before retiring the GATT server.
        synchronized (local) {
            try { if (advertiser != null) advertiser.stopAdvertising(advertise); }
            catch (SecurityException ignored) {}
            catch (RuntimeException ignored) {}
            try { if (server != null) server.close(); }
            catch (SecurityException ignored) {}
            catch (RuntimeException ignored) {}
        }
        synchronized (this) {
            try {
                if (client != null && highPriority) {
                    client.requestConnectionPriority(BluetoothGatt.CONNECTION_PRIORITY_BALANCED);
                }
            } catch (SecurityException ignored) {}
            catch (RuntimeException ignored) {}
        }
        try { if (client != null) client.disconnect(); }
        catch (SecurityException ignored) {}
        catch (RuntimeException ignored) {}
        try { if (client != null) client.close(); }
        catch (SecurityException ignored) {}
        catch (RuntimeException ignored) {}
    }
}
