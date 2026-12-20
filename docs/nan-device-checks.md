# Wi-Fi Aware device checks

Run from the workspace root. Use two consenting physical devices with
Wi-Fi Aware hardware. Keep both apps foregrounded. Use the same source
revision and the experimental service bytes
`5f666f637465742d6e616e2e5f746370` on both devices.

## Verification results

The iOS host was built with Xcode 27.3 for iOS 26.0. The signed host
passed entitlement and service checks. The Android build used SDK 37.0,
NDK 30.0.16248370 and Gradle 9.9.4. The iOS 26.5 simulator and Android
API 31 and 37 emulators reported unsupported hardware.

### Physical checks on 2026-12-20

The iPhone 16 (iOS 27.2.1) and iPad (10th generation, iPadOS 27.2.1)
completed paired transfers in both roles. Each sweep verified 435 MiB per
direction with pinned identities, byte counts, BLAKE3 and orderly close.
The final build rejected an incorrect pin and recovered after cancellation.
The remote endpoint sometimes detected cancellation only after its 30 s
progress timeout.

Of 24 attempts across builds, eight completed the workload, four rejected
a wrong pin and three were cancelled intentionally. Nine were incomplete,
including three discovery or path timeouts and two path losses during
transfer. Operation without a shared access point remains unverified.

The Pixel 8a completed 400 alternating discovery registrations and
cancellations on Android 17. Neither direction of iPhone–Pixel discovery
produced a match. On API 37.2 the Pixel reported no pairing support and
rejected both manual and framework-managed PIN pairing before selection.
Android-to-Android data paths remain untested.

## Apple mobile

Use Xcode with an iPhoneOS 26+ SDK, XcodeGen and iOS/iPadOS 26+ hardware.
The app links the optimized static library directly.

```sh
rustup target add aarch64-apple-ios
export IPHONEOS_DEPLOYMENT_TARGET=26.0
cargo build -p foctet-nan --locked --release --features native --target aarch64-apple-ios --example nan_mobile
app=foctet-nan/examples/mobile/ios
python3 scripts/check-nan-host.py
xcrun --sdk iphoneos swiftc -typecheck -parse-as-library -target arm64-apple-ios26.0 \
  -sdk "$(xcrun --sdk iphoneos --show-sdk-path)" -import-objc-header "$app/Bridge.h" \
  foctet-nan/apple/FoctetNan.swift "$app/NANCheck.swift"
xcodegen generate --spec "$app/project.yml"
xcodebuild -project "$app/NANCheck.xcodeproj" -scheme NANCheck -configuration Release \
  -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
open "$app/NANCheck.xcodeproj"
```

Select a development team, a unique bundle ID and a profile permitting
Wi-Fi Aware. Build and sign the device app in Xcode. Point `SIGNED_APP` to
that built application and inspect the signed roles independently.

```sh
roles=$(mktemp)
codesign -d --entitlements - --xml "$SIGNED_APP" > "$roles"
python3 scripts/check-nan-host.py "$SIGNED_APP/Info.plist" "$roles"
rm -f "$roles"
```

For another host include [FoctetNan.swift](../foctet-nan/apple/FoctetNan.swift)
and import [FoctetNan.h](../foctet-nan/apple/FoctetNan.h) through its
bridging header. Include the sample's `WiFiAwareServices` declarations
with empty Publishable and Subscribable dictionaries and the
`com.apple.developer.wifi-aware` Publish and Subscribe array.
The host uses the system pairing UI. It requests no camera, Bluetooth,
location or Bonjour access and uses no general LAN discovery. Review any
additional privacy descriptions for APIs your own host adds.

Call `FoctetNan.shared.install()` on the main actor. Choose **Publisher**
and tap **Pair a subscriber**. Choose **Subscriber** on the other device
and tap **Find a publisher**. Use the system picker and pairing sheet,
then select one authorized device. The demo closes its pairing UI after
two minutes or on backgrounding. The host observes
`WAPairedDevice.allDevices` and sets `selected` before discovery.
Dismissal grants no automatic Foctet authorization. Cancel when leaving
the foreground. Session close preserves OS pairings.
The [Apple connection guide](https://developer.apple.com/documentation/wifiaware/connecting-paired-devices)
describes the provider and path metadata. The sample checks that
`currentPath.wifiAware` names the selected device. It gates new I/O
and completion delivery during revalidation. On a satisfied path
without metadata it rechecks the same connection up to five times at
50 ms intervals. A mismatched peer or unsatisfied path fails closed.
Network.framework
delivers a connected stream and path together, so path time includes
connection setup and the following TCP interval measures notification
handoff only. Do not interpret that interval as an independent TCP RTT.

### Two-device USB automation

Install the same signed Debug host on two trusted, unlocked devices.
Pair using the system controls above and confirm each authorized list
contains exactly the intended counterpart. Stop if either list contains
an unexpected device. The runner replaces the running app processes.
Use the wired CoreDevice identifiers from `xcrun devicectl list devices`.

```sh
runner=scripts/check-nan-apple-pair.py
python3 "$runner" --publisher "$PHONE" --subscriber "$PAD" --wrong-pin
python3 "$runner" --publisher "$PHONE" --subscriber "$PAD" --cancel
python3 "$runner" --publisher "$PHONE" --subscriber "$PAD"
python3 "$runner" --publisher "$PAD" --subscriber "$PHONE"
```

The runner uses the trusted USB host for out-of-band public pin exchange
and reads redacted progress. Choose both devices independently of wireless
discovery. The Debug app requires an explicit trial identifier and role,
and exactly one authorized peer. It generates a new key in memory and
removes the temporary pin files when the trial ends. Only the public
pin crosses USB. No secret, address or pairing code is needed by the
runner. Application records use the native transport. The wrong-pin
control changes the subscriber's expected publisher key. The cancellation
control stops the subscriber after the small turns. Successful trials
require verification of all 18 bulk transfers on both devices and close.
For independent manual verification use the pin controls below.

## Android

Use a JDK 21 installation, Android SDK 37.0, build tools 37.0.0, Gradle
9.9.4, an NDK with ARM64 support and an API 29+ arm64-v8a phone. Set
`ANDROID_HOME` and `ANDROID_NDK_HOME`. On Linux use `linux-x86_64` in
the NDK path.

```sh
rustup target add aarch64-linux-android
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/darwin-x86_64/bin"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android29-clang"
export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
export AR_aarch64_linux_android="$bin/llvm-ar"
cargo build -p foctet-nan --locked --release --features native --target aarch64-linux-android --example nan_mobile
app=foctet-nan/examples/mobile/android
gradle -p "$app" assembleDebug lintDebug
adb -s "$SERIAL" install -r "$app/build/outputs/apk/debug/NANCheck-debug.apk"
adb -s "$SERIAL" shell am start -n org.foctet.nan.demo/.MainActivity
```

The verification APK uses development signing and an optimized Rust
library. For release-mode profiling select the release variant in Android
Studio and sign it locally with your own development key. Do not put
signing material in the repository.

Include [FoctetNan.java](../foctet-nan/android/FoctetNan.java) under
`org.foctet.nan`, apply the bundled consumer R8 rules, load the JNI
library and call `install()` once. Keep the Aware hardware feature optional.
Copy the [manifest permissions](../foctet-nan/examples/mobile/android/src/main/AndroidManifest.xml)
for Wi-Fi and network state and INTERNET. On Android 13+ targeting 33+
request NEARBY_WIFI_DEVICES. The demo never derives location. Remove
`neverForLocation` and review location requirements if your app does.
On older systems enable location services and grant precise location.
The demo requests coarse and fine together for Android 12 compatibility.
The [Android Aware guide](https://developer.android.com/develop/connectivity/wifi/wifi-aware)
covers device availability and permission changes.

1. Check capabilities and grant permissions with **Start / request permission**.
   Codes -2, -3, -4, -5 and -13 indicate absent feature, denied permission,
   unavailable radio or location service, exhausted sessions and unavailable
   path respectively. Do this before generating the invitation.
2. Select **Android PSK** for baseline trials. On the publisher generate
   a fresh invitation. Privately transcribe all 40 case-sensitive characters
   to the subscriber. The demo uses 24 random bytes plus a six-byte checksum.
   It records a SHA-256 fingerprint to reject reuse, including after failure.
   Never use a human password, public pin or discovery data as a credential.
   A production host supplies a confidential high-entropy single-use value
   to `prepare` for each attempt and clears unused credentials on exit.
3. For the optional API 37 route select **Android pairing + PSK** on both
   endpoints. Also enter the publisher's six-digit PIN at the pairing prompt.
   Check pairing cache verification separately on reconnect. Each new path
   still requires a new link PSK. Pairing requires PASN-128, compatible PIN
   bootstrapping and advertised chipset support.
4. For baseline path evidence record a Wi-Fi Aware transport from
   `onCapabilitiesChanged`, the scoped IPv6 link-local address check,
   subscriber TCP protocol and port checks, and interface agreement with
   the returned Network. Never record the actual addresses. The publisher
   advertises a random high port before binding solely on the selected
   interface. A conflict fails the attempt. The subscriber retries refused
   connections only on the same scoped endpoint. On API 37 the separate
   session data-path callback supplies WifiAwareNetworkInfo without a
   Network. Require the returned IPv6 scope and bind the local address on
   that interface. Missing scope fails closed. Verify rejection of competing
   infrastructure connections before trusting either route.

## Single-device automation

With the signed Debug NANCheck app installed, run the following on an
unlocked test iPhone. The launch replaces the running debug session.
The check reads signed-host capabilities and exercises the unselected
peer and undeclared service gates. It never chooses a device or approves
pairing. Wait for the trial status before copying the report.

```sh
xcrun devicectl device process launch --device "$DEVICE" --terminate-existing \
  org.foctet.nan.demo -- --check-apple-host
xcrun devicectl device copy from --device "$DEVICE" --domain-type appDataContainer \
  --domain-identifier org.foctet.nan.demo --source Documents/apple-host.txt \
  --destination "$TMPDIR/apple-host.txt"
```

On Android, grant the demo permission in the foreground. **Test discovery
for selected role** registers with the OS, waits three seconds and stops.
The instrumentation runner cancels as soon as it observes each registration.
It generates disposable credentials and never selects a peer. Keep the
device unlocked, with the demo installed as above, and set `SERIAL` to
the target device.

```sh
app=foctet-nan/examples/mobile/android
gradle -p "$app" assembleDebugAndroidTest
test_apk=$(find "$app/build/outputs/apk/androidTest" -name '*.apk' -print -quit)
adb -s "$SERIAL" install -r -t "$test_apk"
adb -s "$SERIAL" shell am instrument -w org.foctet.nan.demo.test/org.foctet.nan.demo.DiscoveryChecks
```

Require `completed=100` and `INSTRUMENTATION_CODE: -1` (Activity.RESULT_OK).
Check that the test's clients disappear from `dumpsys wifiaware` after
shutdown. Do not save or share unredacted dumps.

For a discovery-only check with a consenting second device, keep its
system publisher sheet visible and run the first two commands in turn.
Then switch to the system picker and run the last two commands separately.
Keep both devices awake. Never share the code or select unrelated devices.

```sh
runner=org.foctet.nan.demo.test/org.foctet.nan.demo.DiscoveryChecks
adb -s "$SERIAL" shell am instrument -w -e observe subscribe "$runner"
adb -s "$SERIAL" shell am instrument -w -e observe active "$runner"
adb -s "$SERIAL" shell am instrument -w -e observe publish "$runner"
adb -s "$SERIAL" shell am instrument -w -e observe solicited "$runner"
```

The normal subscriber counts three-second windows with at least one
`onServiceDiscovered` callback across five registrations. The independent
active subscription uses Android's SDK directly for up to 15 seconds.
The ordinary publisher registers five times. The solicited control holds
one publication for 30 seconds. None of these checks sends a follow-up
or authenticates a peer. A callback establishes a service match only.
Observe the Apple picker separately. An empty list does not identify the
layer that filtered or missed the advertisement.

For the local pin and transfer test, rebuild the mobile example using
`--features native,test-util` in place of `--features native` for the
appropriate target. On Android reassemble and install the APK, then choose
**Local test (no radio)**. On iOS the following separate host has no
Wi-Fi Aware roles or service declarations. Sign it locally with an existing
development profile and launch on the device.

```sh
app=foctet-nan/examples/mobile/ios
xcodegen generate --spec "$app/diagnostics.yml"
open "$app/NANDiagnostics.xcodeproj"
```

NANDiagnostics runs the local test automatically and writes the redacted
result to its app container in `Documents/diagnostics.txt`. A capability
query from this app cannot qualify the signed NANCheck host. Neither
platform uses the virtual stream as a fallback for native sessions.

## Mixed pairing gate

Try iOS publishing first and then reverse roles. Select **Apple pairing probe**
on Android and open DeviceDiscoveryUI on Apple. Android publishers generate
a one-time PIN. Android subscribers enter the PIN displayed by Apple.
The Android probe uses active subscription and solicited publication.
It checks pairing capability before generating a six-digit pairing PIN.
On supported hardware, use the same manual Foctet pin controls to start
its session. No Android follow-up or PSK is required in this mode.

The [Apple Accessory Design Guidelines](https://developer.apple.com/accessories/Accessory-Design-Guidelines.pdf)
require compatible discovery attributes, six-digit display/keypad bootstrap,
NIK caching, PASN-128 and group management protection. The Android
[pairing API](https://developer.android.com/reference/android/net/wifi/aware/AwarePairingConfig)
exposes PIN method and cipher choices. It does not establish that the
driver emits Apple's required attributes. Android's
[data path builder](https://developer.android.com/reference/android/net/wifi/aware/AwareDataPathRequest.Builder)
defaults to an open link. Its
[security builder](https://developer.android.com/reference/android/net/wifi/aware/WifiAwareDataPathSecurityConfig.Builder)
requires independent credentials and exposes no verified mapping from
cached pairing to Apple's protected data path in the inspected SDK.
The probe stops with Incompatible(Pairing) for unsupported bootstrap or
Incompatible(DataPath) after successful pairing. Discovery can time out
earlier. It cannot carry a mixed-platform transfer. The normal app and test
runner use SDK 37.0. Investigate both directions separately with firmware
evidence.

An optional **instrumentation-only** runner requires SDK and device API
37.2 or later. It compares unpaired control registrations, manual pairing
and [framework-offloaded pairing](https://developer.android.com/reference/android/net/wifi/aware/PublishConfig.Builder)
in both roles. Inspect the individual results even when instrumentation
succeeds. Registration is independent of completed pairing or a protected
path. Use the foreground demo with permissions already granted.

```sh
app=foctet-nan/examples/mobile/android
gradle -p "$app" -PnanOffloadProbe assembleDebugAndroidTest
test_apk=$(find "$app/build/outputs/apk/androidTest" -name '*.apk' -print -quit)
adb -s "$SERIAL" install -r -t "$test_apk"
adb -s "$SERIAL" shell am instrument -w -e registration true org.foctet.nan.demo.test/org.foctet.nan.demo.OffloadChecks
# Restore the default instrumentation runner.
gradle -p "$app" assembleDebugAndroidTest
adb -s "$SERIAL" install -r -t "$test_apk"
```

## Transfer and failure checks

Generate a fresh public pin on each device with **New pin**. Independently
verify and type the other device's 64 hex digits. No camera is needed.
Start the publisher, then the subscriber within 30 seconds. Keep the apps
foregrounded. Reject a changed pin by modifying one hex digit and checking
that no application bytes are delivered. Cancel mid-stream, background and
resume, rescind permission, remove the selected pairing, race a second
client and reconnect with fresh pins, new credentials and a new session.
Record which step failed. Authentication means a signer or pin failed,
ProtocolMismatch means encrypted application labels differed, and
UnexpectedEof or PathLost means the transfer is incomplete.

First test with no shared AP, cellular route or external signaling. Repeat
with an unrelated LAN present. Attempt a competing TCP connection over
that LAN, then remove only the Aware path. Require no data on the LAN,
no fallback and a terminal failure on loss. Repeat 100 connect/cancel
cycles and check descriptors, callbacks, native tasks and peak memory.

Record device model, OS and SDK versions, revision, roles, pairing mode,
path evidence, sample count and failure phase. Omit peer identifiers and
secrets.

## Measurement

Use release builds. Separate cold consent, warm discovery, pairing,
path creation, TCP, handshake, confirmation and first application byte.
The subscriber measures round trips for 0, 64, 1,024 and 4,096 bytes.
The publisher measures its turn including the wait for input.
Stream 1, 16 and 128 MiB each way at 16, 64 and 256 KiB of useful data
per record within the cap. Select the optional 512 MiB soak on the
subscriber. The workload sends a receiver-ready turn, consecutive records
of a periodic binary sequence, then checks count and BLAKE3 and returns
a final acknowledgement. The type byte lies outside the useful data cap.
Report useful bytes per elapsed second and final verification time separately.
Use Instruments or Android Studio to record CPU, memory, allocation/copy
costs, completions per second and stalls. Include failed and cancelled trials
in totals. Report raw samples below 20 warm trials, otherwise p50/p95.

Compare throughput only against a control on the same verified path with
the same devices, roles and transfer sizes. The apps do not expose raw TCP.

## Desktop checks

Run `cargo run -p foctet-nan --features native --example nan_probe --locked`.
On Linux inspect unprivileged `iw phy` output locally for NAN interface,
publish/subscribe functions and peer-specific secure NDP commands. Check
driver, firmware and userspace support, IPv6 scope and loss behavior.
An empty PHY inventory, missing access or discovery-only support cannot
qualify a path. On Windows inspect the installed SDK for native Aware
discovery, secured data path and interface binding. The reviewed Windows
Rust projections expose Wi-Fi Direct, which cannot substitute for these.
No Windows SDK host or Ubuntu radio was available. On macOS framework
presence alone is insufficient. Never enable general peer Wi-Fi as a test.
