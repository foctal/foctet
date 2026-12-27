# Temporary Wi-Fi device checks

The [Wi-Fi transport](wifi.md) is experimental. Test the exact host,
station, adapter and OS combination you intend to support. The
[portable tests](testing.md) and [wire vectors](../test-vectors/wifi-v1.json)
cover protocol behavior independently of radio availability.

## Interoperability

| Host or listener | Station or browser | Observed behavior |
| --- | --- | --- |
| Android local-only hotspot | iOS | Bidirectional encrypted transfers succeeded with automatic band selection. Configured hotspots and autonomous groups need separate checks. |
| Windows Wi-Fi Direct legacy group owner | Android or iOS | Bidirectional transfers succeeded with Windows advertising over BLE and an inbound firewall exception. Recheck after the interface enumeration change. |
| Ubuntu access point | Android | A 5 GHz transfer succeeded with separately provisioned DHCP and scoped IPv6 TCP. IPv6 alone did not satisfy the station. |
| Ubuntu access point | iOS | BLE setup timed out before association. |
| macOS Apple peer listener | iOS | Transfers succeeded, but infrastructure Wi-Fi could have carried traffic. The reverse connection timed out. |

A successful trial does not establish support for other role assignments,
repeated connections or every device on the same platform.

## Run a check

Use independently verified devices. Keep Wi-Fi and Bluetooth enabled and
both applications in the foreground. Obtain approval before interrupting
network access. To verify a direct route, isolate the devices from common
infrastructure and check for competing cellular, wired or VPN paths.
Do not delete saved networks. Follow the [platform requirements](wifi.md).

### Desktop

Install the Rust toolchain and native dependencies. On Ubuntu install
`libdbus-1-dev` and `pkg-config`, use NetworkManager and BlueZ with a normal
authorized desktop user. Inspect AP mode support, PolicyKit permissions and
both forwarding settings. Keep sharing disabled. On Windows use MSVC, one
wireless adapter and an inactive Mobile Hotspot. Check Wi-Fi privacy and
Bluetooth availability in the interactive desktop session. For an inbound
block, limit any operator-approved test exception to the executable, local
interface, local address, TCP port and temporary subnet. Remove the
exception afterward. Check for matching explicit block rules and obtain
separate authorization before changing any of them. Restore the original
state and verify it independently. Never disable the firewall.
On macOS build with Xcode and Swift, use a signed executable with local
network, location and Bluetooth access. The example embeds usage strings.

```sh
cargo build --release -p foctet-wifi --features native,ble --example wifi_check --locked
check=target/release/examples/wifi_check
"$check" probe
"$check" check-host approve
"$check" host windows peripheral auto short host-first
# On the station
"$check" join windows central auto short host-first
```

On Windows run `target\release\examples\wifi_check.exe`. Choose role
`host|join`, method `lohs|custom|go|windows|ubuntu|apple`, BLE role
`central|peripheral`, band `auto|prefer5|require5`, workload and order
`host-first|station-first`. Enter the verified peer public pin interactively
and type `approve`. Secrets stay in the authenticated exchange. The host
check binds and closes without offering credentials. The dry probe does
not create a network.

On Ubuntu, check the adapter's physical bands and current channel
restrictions. If automatic selection fails, use a permitted primary
channel. For example, where channel 36 is available, run
`wifi_check check-host approve 36` and then
`wifi_check host ubuntu central prefer5:36 short host-first`.

The Ubuntu backend creates a volatile IPv6 link-local AP. If a client
requires DHCP, have the network administrator provision an isolated
DHCP-only service for the lifetime of that AP. Bind it to the AP interface
and use a non-overlapping private IPv4 subnet. Omit router and DNS options.
Keep forwarding, NAT and connection sharing off. The library does not
launch a DHCP server or change system forwarding settings.

### Mobile builds

Run from the workspace root. Use a Java 21 toolchain, Gradle 9.9.4, Android
SDK 37, NDK and cargo-ndk. The Android artifact targets arm64, minimum API
29. For iOS use Xcode, XcodeGen, Rust iOS targets and a development team with
Hotspot Configuration and Access Wi-Fi Information. Simulator targets below
assume Apple silicon. Keep the separate Wi-Fi target directory to avoid
reusing dependencies built for the NAN sample's higher iOS minimum.

```sh
rustup target add aarch64-linux-android aarch64-apple-ios aarch64-apple-ios-sim
cargo ndk -t arm64-v8a -P 29 build --release -p foctet-wifi --features native,ble --example wifi_mobile --locked
app=foctet-wifi/examples/mobile/android
gradle -p "$app" assembleDebug assembleDebugAndroidTest lintDebug
adb -d install -r "$app/build/outputs/apk/debug/WifiCheck-debug.apk"
adb -d install -r "$app/build/outputs/apk/androidTest/debug/WifiCheck-debug-androidTest.apk"
adb -d shell am instrument -w org.foctet.wifi.demo.test/org.foctet.wifi.demo.Checks
adb -d shell am start -n org.foctet.wifi.demo/.MainActivity
export IPHONEOS_DEPLOYMENT_TARGET=16.0
for target in aarch64-apple-ios aarch64-apple-ios-sim
do
  cargo build --release --target-dir target/wifi-ios --target "$target" -p foctet-wifi --features native,ble --example wifi_mobile --locked
done
app=foctet-wifi/examples/mobile/ios
xcodegen generate --spec "$app/project.yml"
xcodebuild -project "$app/WifiCheck.xcodeproj" -scheme WifiCheck -configuration Debug \
  -destination 'generic/platform=iOS Simulator' ARCHS=arm64 CODE_SIGNING_ALLOWED=NO build
open "$app/WifiCheck.xcodeproj"
```

For an emulator substitute `adb -s emulator-PORT` for `adb -d`. On the
simulator inspect the pin, method, direction, approval and cancellation
controls. Check the physical app signature using
`codesign -d --entitlements :- "$APP"`. Both networking entitlements must
be true. Run the signed target on the phone. Neither simulated environment
qualifies radio behavior.

Generate a fresh pin in each app. Enter the other device's verified public
pin. Use one central and one peripheral, and choose the same method,
workload and first sender. Start the peripheral and then the central. Grant
OS permissions and approve the temporary association. If the first local
network prompt interrupts the trial, check the permission, wait for expiry
and restart with fresh pins. Check both screens for matching verified lengths
and orderly close. Verify actual radio cleanup separately.

## Verify the result

- Confirm that both peers authenticate over BLE, exchange the invitation
  and receipt, and independently authenticate on the selected Wi-Fi path.
- Use `short` for 64 MiB in each direction. Compare the verified lengths
  and check for orderly close on both devices. Use `bench` for a 16 MiB
  warm-up and five 256 MiB transfers each way. The larger `gib` and
  `soak` workloads transfer 1 GiB and 4097 MiB per direction.
- Repeat with fresh pins. Test a wrong pin, permission denial, cancellation
  during setup and transfer, loss of the selected network, and reconnection.
  Confirm the app releases its listener, temporary profile and radio
  registrations. Remove any separately provisioned test service.
- On Windows, repeat group owner shutdown with both immediate approval and
  a delayed response to the station prompt. Keep the host process running
  after close. Verify the virtual adapter disconnects, check the application
  log for delayed Wi-Fi Direct faults and start a second invitation. A
  completed TCP transfer alone does not verify publisher teardown.
- Share only aggregate results. Omit credentials, public pins, network
  names, device identifiers, addresses and raw platform logs.

For a local check without radios, run
`cargo run -p foctet-wifi --features test-util --example wifi_bench --locked -- 1048576`.
This exercises encrypted TCP over loopback. Its throughput does not
predict Wi-Fi performance.
