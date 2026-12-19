# Experimental Foctet BLE channels

Use BLE for small, ordered messages between two foreground applications with
independently verified Ed25519 identities. The central initiates the handshake.
Either peer can send the next message. A live authenticated link qualifies as
a direct path. The application selects a bearer and coordinates complementary
roles. Discovery never opens an IP connection or invokes a relay or mailbox.

The profile is provisional. A successful probe establishes local API access
only. [Verify both roles](#device-verification) on the intended devices.

## Integration

Enable `foctet` with feature `ble` and import `foctet::ble` on native targets.
The standalone `foctet-ble` crate has empty defaults. It accepts a host
implementation of `backend::Backend` through `BleAdapter::new`. Enable `native`
for `BleAdapter::native()` or `test-util` for `testing::pair`. The latter
simulates ATT operations and still requires both signatures and pins. There
is no browser backend.

1. Reuse one adapter per radio. Query `capabilities()` and handle
   `Support::Unknown` by trying the selected role. A failed probe may return
   `Permission` or `RadioUnavailable`. If discovery fails, coordinate a fresh
   attempt with reversed roles. Report `NoComplementaryRole` if neither
   side can publish.
2. Use `PinnedBleAuth::new(signer, expected, "example/1")` on each endpoint.
   The signer can be an `IdentityKeyPair` or a host `HandshakeSigner`.
   Choose a shared protocol identifier of 1–64 printable ASCII bytes.
   Obtain the expected `PeerIdentity` over an independent trusted channel.
3. Start `listen` and promptly await `accept` on the peripheral. On the
   central keep the scan alive while passing a hint from `next` into
   `connect`. Connecting consumes that discovery window. Cancelling, dropping
   or expiring a scan invalidates its hints. The listener transfers its
   reserved service to the accepted channel. Dropping an idle listener stops
   publication. Explicit listener close revokes an active connection too.
   Wait for the previous channel to retire before another accept.
   A new publication returns `BleError::Admission` while the native driver
   is still withdrawing the previous service.
4. Check `peer()` against application authorization policy. Use `send` and
   `recv`, or the `foctet_transport::SecureChannel` methods. One operation
   owns the session at a time. Design explicit turns, especially around key
   rotation. Dropping a polled operation destroys the session. Keep the
   future alive while handling unrelated UI events.
5. `max_payload_len()` currently returns 4,057. Oversize input is rejected
   before sealing. An empty payload is valid. `close()` waits up to two
   seconds for CLOSED or mutual CLOSE. A receiver answers CLOSE and returns
   `BleError::Closed`. An unexpected link loss during a secure operation
   returns `BleError::Disconnected` or a more specific failure. Subsequent
   calls on a terminal channel return `Closed`. Record the first error.
   On failure reconnect with a fresh scan, attempt ID
   and handshake. Never replay an uncertain send automatically.

A completed send means that the remote link acknowledged the last fragment.
It provides no evidence that the peer application accepted or stored the
message. Applications retiring durable work need a separate receipt.

### Native hosts

- **macOS and iOS** use Core Bluetooth on a serial delegate queue. Supply
  `NSBluetoothAlwaysUsageDescription` in the host Info.plist and enable
  Bluetooth access in the macOS App Sandbox when applicable. The macOS
  examples embed a usage string. Run in the foreground. iOS background
  entry revokes the attempt. Hosts must also drop handles on suspension or
  permission loss and rediscover on resume.
- **Windows** uses WinRT, uncached reads, writes with response and dynamic
  GATT requests with deferrals. Packaged hosts declare
  `<DeviceCapability Name="bluetooth" />` in Package.appxmanifest. Verify
  access separately for unpackaged apps. Peripheral role support alone
  cannot guarantee that service registration will succeed. The provider
  stays published for the lifetime of a reserved connection because stopping
  it also interrupts GATT requests. Other devices may still see the service
  UUID. The server checks the reserved device on every read and write.
  A watcher abort during discovery returns `RadioUnavailable`. Check the
  radio and start a new scan before attempting a connection.
- **Linux** requires BlueZ on the system bus, a powered LE controller and
  permission to register a GATT application and advertisement. Install
  `pkg-config` and `libdbus-1-dev` on Ubuntu before building the native
  feature. Discovery requests LE only. BlueZ can still choose BR/EDR for
  a dual-mode peer during `Device1.Connect`. A dedicated LE-only controller
  avoids that selection. The adapter leaves host radio settings unchanged.

  Peripheral operation requires the daemon to pass the ATT write type in
  the `WriteValue` options. Stock Ubuntu 24.04 BlueZ 5.72 omitted `type`
  even for an ATT Write Request. `bluer` 0.17.4 defaults an absent type to
  `Command`, so the server rejects the first write. Advertising can still
  succeed. Do not treat an unknown write type as an acknowledged write.
- **Android** requires a host JNI library and the bundled
  `foctet-ble/android/FoctetBle.java` under package `org.foctet.ble`. Use
  API 23 or newer and compile with API 33 or newer. Keep the class and its
  methods in shrinker rules. Export the bridge JNI entry points from the
  host library, load it and call `new FoctetBle(context).install()` once
  before creating the native adapter. Request the applicable Android 12+
  runtime permissions `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT` and
  `BLUETOOTH_ADVERTISE`. Check legacy Bluetooth and location permissions
  and location service state on older systems. Close handles when the app
  leaves the foreground. Recheck permissions before each attempt.

See the platform guidance for [Core Bluetooth](https://developer.apple.com/library/archive/documentation/NetworkingInternetWeb/Conceptual/CoreBluetooth_concepts/PerformingCommonPeripheralRoleTasks/PerformingCommonPeripheralRoleTasks.html),
[WinRT GATT servers](https://learn.microsoft.com/en-us/windows/apps/develop/devices-sensors/gatt-server),
[BlueZ GATT](https://bluez.readthedocs.io/en/latest/gatt-api/) and
[Android permissions](https://developer.android.com/develop/connectivity/bluetooth/bt-permissions).

## Link profile v1

Only the service UUID appears in application advertising data. Native adapters
use polling without Wake notifications. By default each direction negotiates
the smallest of the peer offer, local single-operation capacity, ATT MTU
minus three, and 244 bytes. An unknown capacity or a legacy 20-byte offer
keeps that direction at 20 bytes. Use
`BleConfig::default().with_limits(Limits::default())` to cap both at 20.
The selected limits stay fixed for the link. A smaller observed capacity
ends the link. A larger capacity can be used on the next connection.

Android uses the reported MTU, Windows uses the GATT session PDU size,
and Linux uses BlueZ characteristic and request limits. Core Bluetooth
uses the smaller of the two write limits on the central and the requester's
maximum update length on the peripheral. Long-write support alone cannot
establish a limit. Up still requires a write response. Custom backends can
pass requester-specific bounds to `Port::request_with_limits`.

Android centrals request high connection priority and Apple peripherals
request low latency for the reserved peer. On teardown they request
balanced priority and medium latency respectively, when possible. The OS
controls the effective settings. Update the Android Java bridge and Rust
library together to enable MTU reporting.

| Attribute | UUID | Access |
| --- | --- | --- |
| Service | `563cd528-e357-4adc-86d9-044b58a38d38` | Discovery |
| Up | `9ebcc812-60bc-46d8-924e-b9543ce124a5` | Write with response |
| Down | `e0417f0a-bbea-4894-8998-121e91c7de77` | Uncached dynamic read |
| Wake | `40a49db9-8ada-4c6d-b0d3-badb370c8efa` | Reserved |

Each offset-zero value has one versioned opcode. Integers are big endian.

| Hex | Direction | Body |
| --- | --- | --- |
| 10 OPEN | Up | Random u64 attempt ID and u16 Up and Down offers |
| 11 ACCEPT | Down | Same ID and selected u16 limits |
| 12 DATA | Both | u32 message number, u16 offset, u16 total and fragment |
| 13 ADVANCE | Up | u32 Down message number and u16 end offset |
| 14 EMPTY | Down | Empty |
| 15 BUSY | Down | Empty |

Reject other operations, nonzero offsets, unsupported writes and unidentified
requesters. OPEN reserves one requester. Reads before OPEN fail. ACCEPT stays
stable until the first Up DATA. Each direction starts at number 1 and offset
zero. DATA fills the available space through the end of its message. Reject
gaps, overlaps, changed totals, zero-length fragments and counter overflow.

Up progresses on acknowledged writes. Down remains immutable until an exact
ADVANCE. A full inbox delays advancement. ACCEPT grants the first Up start.
After that, drain Down and require a fresh EMPTY before each new Up message.
BUSY grants no credit. Poll at least every four Up writes and back off from
30 to 250 ms when idle. Only fragment progress refreshes transfer deadlines.
Each driver generation uses separate callback queues and one-shot replies.
Host backends must reject prepared writes, commands and blobs, preserve
requester identity, discard stale completions, signal resets and stop on
cancellation. Never log native addresses, keys, raw errors or payloads.

### Authenticated profile

Each direction first carries exactly one signed Draft v0 hello. The raw
control limit is 199 bytes. The secure owner then leases one reliable-message
endpoint from that session. Frames are at most 4,096 bytes. Stream 1 uses
flags zero and a one-byte encrypted prefix.

| Hex | Meaning | Remaining plaintext |
| --- | --- | --- |
| 01 / 02 | CONFIRM / CONFIRMED | Exact OPEN and ACCEPT, u8 protocol length and protocol bytes |
| 03 | PAYLOAD | 0–4,057 bytes |
| 04 | REKEY_NEXT | Empty, followed by one encrypted Draft v0 rekey on stream 0 |
| 05 / 06 | CLOSE / CLOSED | Empty |

Each side compares the entire confirmation with its own transcript before
returning a channel. Rekey turns alternate, starting with the central. At
8 MiB in either direction or 450 seconds, the next eligible sender rotates
before its payload. A generation expires at 16 MiB per direction or 900
seconds. An unexpected generation or turn is terminal.

Discovery retains at most 32 hints for 30 seconds. One adapter admits one
handshake at a time, with a burst of two and six per minute. Setup has a
10-second timeout and the handshake including confirmation has 30 seconds.
The queues hold four messages per direction and 16 native requests. Each
transfer has a five-second progress timeout and a 120-second total timeout.
An idle link expires after 60 seconds.

The service UUID and signed identity public keys can be observed before
confirmation. Use short discovery windows and peer-scoped keys where needed.
RSSI offers no proof of proximity. An active relay can extend radio range.

## Device verification

Check local access, scanning and service registration separately.

```sh
cargo run -p foctet-ble --features native --example ble_probe --locked
cargo run -p foctet-ble --features native --example ble_probe --locked -- scan
cargo run -p foctet-ble --features native --example ble_probe --locked -- publish
```

Follow the [device checks](ble-device-checks.md) to run the desktop, iOS
and Android examples. They share a pinned echo protocol. A basic run checks
authentication, exact echoes of 0, 1,024 and 4,057 bytes, and orderly close.
The extended workload adds segmented 4 KiB and 64 KiB transfers.

On a live central, `BleChannel::gatt_stats()` reports successful operations
since setup, including the handshake. Each category records a count, total
duration and maximum duration. The examples show count, mean and maximum.
Times include local queueing and backend dispatch through completion.
They do not measure the radio connection interval. Counters retain no
payloads or device identifiers. Read them before closing the channel.

### Hardware coverage

These results describe individual foreground trials. Hardware, drivers
and OS permissions can affect either role. Only the macOS and Android
pair has been verified here with negotiated values above 20 bytes.

| Device pair | Observed interoperability |
| --- | --- |
| macOS and Windows | Basic exchange in both role assignments. A watcher abort may require a fresh scan. |
| macOS and Android | Basic exchange at 20 and 244 bytes in both role assignments. Extended exchange at 244 bytes in both assignments. A mismatched pin prevented delivery and cancellation stopped the transfer in each case. |
| macOS and iOS | Device exchange reported. Coverage of each role was not recorded separately. |
| macOS and Linux | The Linux central completed a basic exchange with an LE-only controller and USB autosuspend disabled. Stock Ubuntu 24.04 BlueZ 5.72 could advertise as a peripheral but could not accept OPEN. See [Linux requirements](#native-hosts). |

Other pairings, fully offline operation and sustained transfer reliability
require separate verification.
