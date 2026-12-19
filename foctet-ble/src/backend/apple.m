#import <CoreBluetooth/CoreBluetooth.h>
#import <Foundation/Foundation.h>

extern void fb_state(uint64_t, int);
extern void fb_found(uint64_t, const uint8_t *, int16_t);
extern void fb_complete(uint64_t, uint64_t, const uint8_t *, size_t);
extern int fb_request(uint64_t, const uint8_t *, uint8_t *, int, size_t, size_t);
extern bool fb_capacity(uint64_t, size_t, bool);

@interface FoctetBLE : NSObject <CBCentralManagerDelegate, CBPeripheralDelegate, CBPeripheralManagerDelegate>
@property uint64_t key, pending;
@property BOOL pendingWrite;
@property int mode;
@property (strong) dispatch_queue_t queue;
@property (strong) NSUUID *peer;
@property (strong) CBUUID *service, *up, *down;
@property (strong) CBCentralManager *central;
@property (strong) CBPeripheralManager *server;
@property (strong) CBPeripheral *remote;
@property (strong) CBCentral *reserved;
@property (strong) CBCharacteristic *write, *read;
@end

@implementation FoctetBLE
// A write command must fit in one ATT PDU. Use its size only as an
// MTU bound. All actual writes still require a response.
- (NSUInteger)clientLimit {
    NSUInteger single = [self.remote maximumWriteValueLengthForType:CBCharacteristicWriteWithoutResponse];
    NSUInteger acknowledged = [self.remote maximumWriteValueLengthForType:CBCharacteristicWriteWithResponse];
    return MIN(single, acknowledged);
}
- (void)suspend:(NSNotification *)note { fb_state(self.key, 7); }
- (BOOL)powered:(CBManagerState)state {
    switch (state) {
        case CBManagerStatePoweredOn: return YES;
        case CBManagerStateUnknown: break;
        case CBManagerStateUnauthorized: fb_state(self.key, 1); break;
        case CBManagerStateUnsupported: fb_state(self.key, 3); break;
        case CBManagerStateResetting:
        case CBManagerStatePoweredOff: fb_state(self.key, 2); break;
        default: fb_state(self.key, 4); break;
    }
    return NO;
}
- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    if (![self powered:central.state]) return;
    if (self.mode == 3) {
        self.remote = [central retrievePeripheralsWithIdentifiers:@[self.peer]].firstObject;
        if (!self.remote) { fb_state(self.key, 4); return; }
        self.remote.delegate = self;
        [central connectPeripheral:self.remote options:nil];
    } else {
        if (self.mode == 1) [central scanForPeripheralsWithServices:@[self.service] options:nil];
        fb_state(self.key, 0);
    }
}
- (void)centralManager:(CBCentralManager *)central didDiscoverPeripheral:(CBPeripheral *)p
     advertisementData:(NSDictionary *)ad RSSI:(NSNumber *)rssi {
    uuid_t token;
    [p.identifier getUUIDBytes:token];
    fb_found(self.key, token, rssi.shortValue);
}
- (void)centralManager:(CBCentralManager *)central didConnectPeripheral:(CBPeripheral *)p {
    [p discoverServices:@[self.service]];
}
- (void)centralManager:(CBCentralManager *)central didFailToConnectPeripheral:(CBPeripheral *)p error:(NSError *)error {
    fb_state(self.key, 4);
}
- (void)centralManager:(CBCentralManager *)central didDisconnectPeripheral:(CBPeripheral *)p error:(NSError *)error {
    fb_state(self.key, 5);
}
- (void)peripheral:(CBPeripheral *)p didModifyServices:(NSArray<CBService *> *)invalidated {
    for (CBService *s in invalidated) {
        if ([s.UUID isEqual:self.service]) { fb_state(self.key, 6); return; }
    }
}
- (void)peripheral:(CBPeripheral *)p didDiscoverServices:(NSError *)error {
    if (error || p != self.remote) { fb_state(self.key, 4); return; }
    CBService *match = nil;
    for (CBService *s in p.services) {
        if (![s.UUID isEqual:self.service]) continue;
        if (match || !s.isPrimary) { fb_state(self.key, 6); return; }
        match = s;
    }
    if (!match) { fb_state(self.key, 6); return; }
    [p discoverCharacteristics:@[self.up, self.down] forService:match];
}
- (void)peripheral:(CBPeripheral *)p didDiscoverCharacteristicsForService:(CBService *)s error:(NSError *)error {
    if (error || p != self.remote || ![s.UUID isEqual:self.service]) { fb_state(self.key, 4); return; }
    for (CBCharacteristic *c in s.characteristics) {
        if ([c.UUID isEqual:self.up]) {
            if (self.write || !(c.properties & CBCharacteristicPropertyWrite)) { fb_state(self.key, 6); return; }
            self.write = c;
        } else if ([c.UUID isEqual:self.down]) {
            if (self.read || !(c.properties & CBCharacteristicPropertyRead)) { fb_state(self.key, 6); return; }
            self.read = c;
        }
    }
    if (!self.write || !self.read) { fb_state(self.key, 6); return; }
    fb_capacity(self.key, [self clientLimit], true);
}
- (void)peripheral:(CBPeripheral *)p didWriteValueForCharacteristic:(CBCharacteristic *)c error:(NSError *)error {
    if (!self.pending) return;
    if (error || p != self.remote || !self.pendingWrite || c != self.write) { fb_state(self.key, 4); return; }
    fb_complete(self.key, self.pending, NULL, 0);
    self.pending = 0;
}
- (void)peripheral:(CBPeripheral *)p didUpdateValueForCharacteristic:(CBCharacteristic *)c error:(NSError *)error {
    if (!self.pending) return;
    if (error || p != self.remote || self.pendingWrite || c != self.read || !c.value) { fb_state(self.key, 4); return; }
    NSData *data = c.value;
    fb_complete(self.key, self.pending, data.bytes, data.length);
    self.pending = 0;
}
- (void)peripheralManagerDidUpdateState:(CBPeripheralManager *)server {
    if (![self powered:server.state]) return;
    CBMutableService *service = [[CBMutableService alloc] initWithType:self.service primary:YES];
    self.write = [[CBMutableCharacteristic alloc] initWithType:self.up properties:CBCharacteristicPropertyWrite
        value:nil permissions:CBAttributePermissionsWriteable];
    self.read = [[CBMutableCharacteristic alloc] initWithType:self.down properties:CBCharacteristicPropertyRead
        value:nil permissions:CBAttributePermissionsReadable];
    service.characteristics = @[self.write, self.read];
    [server addService:service];
}
- (void)peripheralManager:(CBPeripheralManager *)server didAddService:(CBService *)service error:(NSError *)error {
    if (error) { fb_state(self.key, 3); return; }
    [server startAdvertising:@{ CBAdvertisementDataServiceUUIDsKey: @[self.service] }];
}
- (void)peripheralManagerDidStartAdvertising:(CBPeripheralManager *)server error:(NSError *)error {
    fb_state(self.key, error ? 3 : 0);
}
- (void)handle:(CBATTRequest *)req write:(BOOL)write {
    uuid_t token;
    uint8_t data[244] = {0};
    CBATTError status = CBATTErrorRequestNotSupported;
    if (req.offset == 0 && req.central && [req.characteristic.UUID isEqual:(write ? self.up : self.down)]
        && (!write || (req.value.length && req.value.length <= sizeof(data)))) {
        [req.central.identifier getUUIDBytes:token];
        if (write) [req.value getBytes:data length:req.value.length];
        // Notifications also have a three-byte ATT header. Bound the
        // dynamic response by this requester's single-PDU capacity.
        int n = fb_request(self.key, token, data, write ? (int)req.value.length : -1,
                           sizeof(data), req.central.maximumUpdateValueLength);
        if (n >= 0) {
            if (write && !self.reserved) {
                self.reserved = req.central;
                if (self.server.isAdvertising) [self.server stopAdvertising];
                [self.server setDesiredConnectionLatency:CBPeripheralManagerConnectionLatencyLow
                                             forCentral:self.reserved];
            }
            if (!write) req.value = [NSData dataWithBytes:data length:n];
            status = CBATTErrorSuccess;
        }
    }
    [self.server respondToRequest:req withResult:status];
}
- (void)peripheralManager:(CBPeripheralManager *)server didReceiveReadRequest:(CBATTRequest *)request {
    [self handle:request write:NO];
}
- (void)peripheralManager:(CBPeripheralManager *)server didReceiveWriteRequests:(NSArray<CBATTRequest *> *)requests {
    if (requests.count == 1) [self handle:requests.firstObject write:YES];
    else if (requests.count) [server respondToRequest:requests.firstObject withResult:CBATTErrorRequestNotSupported];
}
@end

void *fb_start(uint64_t key, int mode, const uint8_t *device, const char *service, const char *up, const char *down) {
    @autoreleasepool {
        FoctetBLE *d = [FoctetBLE new];
        d.queue = dispatch_queue_create("foctet.ble", DISPATCH_QUEUE_SERIAL);
        d.key = key;
        d.mode = mode;
        d.service = [CBUUID UUIDWithString:@(service)];
        d.up = [CBUUID UUIDWithString:@(up)];
        d.down = [CBUUID UUIDWithString:@(down)];
        d.peer = [[NSUUID alloc] initWithUUIDBytes:device];
#if TARGET_OS_IOS
        [[NSNotificationCenter defaultCenter] addObserver:d selector:@selector(suspend:)
            name:@"UIApplicationDidEnterBackgroundNotification" object:nil];
#endif
        dispatch_async(d.queue, ^{
            if (mode == 2) d.server = [[CBPeripheralManager alloc] initWithDelegate:d queue:d.queue];
            else d.central = [[CBCentralManager alloc] initWithDelegate:d queue:d.queue
                options:@{CBCentralManagerOptionShowPowerAlertKey: @NO}];
        });
        return (__bridge_retained void *)d;
    }
}
void fb_command(void *handle, uint64_t op, const uint8_t *bytes, size_t len) {
    @autoreleasepool {
        FoctetBLE *d = (__bridge FoctetBLE *)handle;
        NSData *data = bytes ? [NSData dataWithBytes:bytes length:len] : nil;
        dispatch_async(d.queue, ^{
            if (!fb_capacity(d.key, [d clientLimit], false)) return;
            if (d.pending) { fb_state(d.key, 4); return; }
            d.pending = op;
            d.pendingWrite = data != nil;
            if (data) [d.remote writeValue:data forCharacteristic:d.write type:CBCharacteristicWriteWithResponse];
            else [d.remote readValueForCharacteristic:d.read];
        });
    }
}
void fb_stop(void *handle) {
    @autoreleasepool {
        FoctetBLE *d = (__bridge_transfer FoctetBLE *)handle;
        if (!d) return;
        dispatch_sync(d.queue, ^{
            [[NSNotificationCenter defaultCenter] removeObserver:d];
            d.server.delegate = nil;
            d.central.delegate = nil;
            d.remote.delegate = nil;
            if (d.central.isScanning) [d.central stopScan];
            if (d.remote) [d.central cancelPeripheralConnection:d.remote];
            if (d.server.isAdvertising) [d.server stopAdvertising];
            if (d.server.state == CBManagerStatePoweredOn) {
                if (d.reserved) {
                    [d.server setDesiredConnectionLatency:CBPeripheralManagerConnectionLatencyMedium
                                              forCentral:d.reserved];
                }
                [d.server removeAllServices];
            }
        });
    }
}
