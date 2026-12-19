package org.foctet.ble;

import android.bluetooth.*;
import android.bluetooth.le.*;
import android.content.Context;
import android.os.Build;
import android.os.ParcelUuid;
import java.util.Collections;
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
    private volatile long operation;
    private volatile boolean stopped;
    private volatile BluetoothDevice owner;

    public FoctetBle(Context context) { this.context = context.getApplicationContext(); }
    public native void install();
    private static native void state(long key, int code);
    private static native void found(long key, byte[] device, int rssi);
    private static native void complete(long key, long operation, byte[] value);
    private static native byte[] request(long key, byte[] device, byte[] value);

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

    private void open(int mode, byte[] device) {
        BluetoothManager manager = context.getSystemService(BluetoothManager.class);
        BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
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
            found(key, token(result.getDevice()), result.getRssi());
        }
        public void onScanFailed(int error) { state(key, 4); }
    };
    private final AdvertiseCallback advertise = new AdvertiseCallback() {
        public void onStartSuccess(AdvertiseSettings settings) { state(key, 0); }
        public void onStartFailure(int error) { state(key, 3); }
    };
    private final BluetoothGattServerCallback local = new BluetoothGattServerCallback() {
        public void onServiceAdded(int status, BluetoothGattService s) {
            if (stopped) return;
            if (status != BluetoothGatt.GATT_SUCCESS) { state(key, 3); return; }
            try {
                advertiser.startAdvertising(new AdvertiseSettings.Builder().setConnectable(true).build(),
                        new AdvertiseData.Builder().addServiceUuid(new ParcelUuid(service)).build(), advertise);
            } catch (SecurityException denied) { state(key, 1); }
            catch (RuntimeException failure) { state(key, 4); }
        }
        public void onConnectionStateChange(BluetoothDevice device, int status, int next) {
            if (device.equals(owner) && next == BluetoothProfile.STATE_DISCONNECTED) state(key, 4);
        }
        public void onCharacteristicReadRequest(BluetoothDevice device, int id, int offset,
                                                BluetoothGattCharacteristic characteristic) {
            respond(device, id, offset == 0 && down.equals(characteristic.getUuid()), null);
        }
        public void onCharacteristicWriteRequest(BluetoothDevice device, int id, BluetoothGattCharacteristic characteristic,
                                                  boolean prepare, boolean response, int offset, byte[] data) {
            if (response) respond(device, id, !prepare && offset == 0 && up.equals(characteristic.getUuid())
                    && data != null && data.length <= 20, data);
        }
        public void onExecuteWrite(BluetoothDevice device, int id, boolean execute) {
            respond(device, id, false, null);
        }
        private void respond(BluetoothDevice device, int id, boolean valid, byte[] data) {
            if (stopped) return;
            try {
                byte[] result = valid ? request(key, token(device), data) : null;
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
            try {
                if (status != BluetoothGatt.GATT_SUCCESS || next != BluetoothProfile.STATE_CONNECTED
                        || !gatt.discoverServices()) state(key, 4);
            } catch (SecurityException denied) { state(key, 1); }
        }
        public void onServicesDiscovered(BluetoothGatt gatt, int status) {
            BluetoothGattService s = gatt.getService(service);
            if (status != BluetoothGatt.GATT_SUCCESS || s == null) { state(key, 4); return; }
            read = s.getCharacteristic(down);
            write = s.getCharacteristic(up);
            state(key, read != null && write != null ? 0 : 4);
        }
        public void onCharacteristicRead(BluetoothGatt g, BluetoothGattCharacteristic c, int status) {
            finish(c == read, status, c.getValue());
        }
        public void onCharacteristicRead(BluetoothGatt g, BluetoothGattCharacteristic c, byte[] value, int status) {
            finish(c == read, status, value);
        }
        public void onCharacteristicWrite(BluetoothGatt g, BluetoothGattCharacteristic c, int status) {
            finish(c == write, status, new byte[0]);
        }
        private void finish(boolean expected, int status, byte[] value) {
            long id = operation;
            operation = 0;
            if (expected && status == BluetoothGatt.GATT_SUCCESS && value != null) complete(key, id, value);
            else state(key, 4);
        }
    };

    private void submit(long id, byte[] bytes) {
        operation = id;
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
    }

    private void stop() {
        stopped = true;
        try { if (scanner != null) scanner.stopScan(scan); } catch (RuntimeException ignored) {}
        try { if (advertiser != null) advertiser.stopAdvertising(advertise); } catch (RuntimeException ignored) {}
        try { if (server != null) server.close(); } catch (RuntimeException ignored) {}
        try { if (client != null) client.disconnect(); } finally { if (client != null) client.close(); }
    }
}
