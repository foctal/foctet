# Wi-Fi Aware device checks

Run from the workspace root. Use two consenting physical devices with
Wi-Fi Aware hardware. Keep both apps foregrounded. Use the same source
revision and the experimental service bytes
`5f666f637465742d6e616e2e5f746370` on both devices.

## Verification results

Tests used the working tree based on
`31c8de84e2e78e9fd2d691e81953549aded68f84` with optimized Rust.
Xcode 27.3 built the iOS 26.0 target with the iPhoneOS 27.3 SDK.
Signature, entitlements and service declarations passed validation on the
signed Debug host. Android SDK 37.0, NDK 30.0.16248370 and Gradle 9.9.4
built the Android app with all nine JNI symbols. The iOS 26.5 simulator
and Android API 31 and 37 emulators reported unsupported hardware.

The [release workload test](testing.md#wi-fi-aware) verified 435 MiB per
direction over a virtual link. Three runs took 3.41–3.42 s with a peak
process footprint of 8.2–10.4 MB for both endpoints combined. The largest
completed bridge block was 65,536 bytes. These measurements exclude radio
and OS pairing costs.

### Physical checks on 2026-12-20

The physical devices ran development-signed hosts. Local virtual stream
times cover one successful bidirectional workload with both endpoints
inside a single device. The iPhone and Pixel each rejected an incorrect
pin first, then completed the workload with fresh identities, BLAKE3
verification and orderly close.

| Device | OS build | Local virtual stream | Native observations |
| --- | --- | --- | --- |
| iPhone 16 | iOS 27.2.1 (24B156) | 3.47 s | The diagnostics app without Aware roles reported unavailable. Signed NANCheck reported Wi-Fi Aware support and resolved both service declarations. |
| iPad (10th generation) | iPadOS 27.2.1 (24B156) | — | Signed NANCheck reported Wi-Fi Aware support and resolved both service declarations. |
| Pixel 8a | Android 17 (CP2A.260805.005), API 37 | 5.66 s | Nearby permission granted, Aware available, PSK capability reported. OS pairing unsupported and pairing cipher mask zero. |

### Android discovery registration

The Pixel 8a completed four runs of 100 alternating registrations and
cancellations. Runs 1–3 used Android 17 build CP2A.260805.005. Run 4
used CP4A.261205.008.B2 (API 37.2). Each row covers 50 samples per role.
Times include framework calls and up to 10 ms of polling delay.

| Run | Publish p50 / p95 (ms) | Subscribe p50 / p95 (ms) | Open descriptors at cycles 10 / 50 / 100 |
| --- | ---: | ---: | ---: |
| 1 | 324 / 392 | 314 / 397 | 166 / 165 / 165 |
| 2 | 332 / 429 | 345 / 397 | 166 / 165 / 165 |
| 3 | 350 / 400 | 345 / 454 | 166 / 165 / 165 |
| 4 | 331 / 467 | 332 / 408 | 165 / 164 / 164 |

Sampled process PSS ranged from 104309 to 107459 KiB across these
checkpoints. Samples cannot establish peak memory or rule out leaks.
OS registration alone does not verify peer discovery or a data path.

### Apple and Android interoperability

With the iPhone 16 publisher prompt visible, neither Pixel build found
a match in five three-second passive subscriptions and one 15-second
active subscription per build. With the Pixel publishing, the iPhone
picker showed no Pixel during observation. The first build registered
15 ordinary publications. The second registered ten ordinary publications
and a 30-second solicited publication. Only the second trial used the
picker configuration verified with the iPad. Observation was intermittent.

The API 37.2 registration probe reported SDK_INT_FULL 3700002, pairing
unsupported, zero pairing cipher and offloaded bootstrap masks, and data
cipher mask 1. Both unpaired controls registered. Both manual PIN requests
and both framework-offloaded requests were rejected at the session call
with IllegalArgumentException, before any peer selection or data path.
These local results block pairing on this build regardless of discovery.
They do not identify why unpaired discovery returned no candidate.

### Paired Apple trials

The iPhone and iPad each rejected an undeclared service in both roles
and returned `PairingRequired` on 100 alternating attempts without a
selected device. For pairing, the iPhone picker received the Wi-Fi Aware
browser's configured parameters and descriptor. Both devices retained
system authorization across launches and role reversal. Each trial
generated fresh Foctet identities.

Each completed sweep verified 435 MiB per direction, including 1, 16 and
128 MiB transfers at each record size. Both endpoints required the selected
device's identity on the Wi-Fi Aware path, the peer pin, the encrypted
profile exchange, byte counts, BLAKE3 and orderly close. The network
configuration was left unchanged. These trials do not qualify operation
without a shared AP, competing LAN connections, deliberate interface loss
or raw TCP performance.

The 24 automated launch attempts across builds included eight full
sweeps, four intentional wrong-pin refusals, three intentional mid-transfer
cancellations and nine incomplete trials. The latter comprised three USB
setup failures, one interrupted run, three discovery or path timeouts
(including one attempted cancellation) and two path losses during bulk
transfer. The final build completed a full sweep in each role and both
negative controls. Intermittent path loss and setup failures remain
unresolved.

During the final cancellation trial the iPhone subscriber stopped locally
after a verified 1 MiB transfer. The iPad publisher stopped on its 30 s
progress timeout. In the wrong-pin control the iPad subscriber rejected
authentication before application data. The iPhone publisher stopped on
its 5 s confirmation timeout. Neither control produced a false success.
A fresh connection succeeded after each control. Explicit TCP stream
termination did not guarantee immediate notification at the remote end.

Final build, one 128 MiB sample per cell. Each entry gives sender goodput
in decimal MB/s followed by final verification time in ms. These are
individual observations from a Debug host with optimized Rust.

| Publisher | Sender | 16 KiB | 64 KiB | 256 KiB |
| --- | --- | ---: | ---: | ---: |
| iPad | iPad | 62.86 / 73.04 | 61.83 / 52.66 | 63.21 / 63.84 |
| iPad | iPhone | 55.07 / 34.38 | 66.11 / 29.32 | 42.46 / 91.69 |
| iPhone | iPhone | 73.22 / 47.71 | 80.76 / 41.95 | 49.08 / 32.48 |
| iPhone | iPad | 67.13 / 45.08 | 65.22 / 57.87 | 58.26 / 43.33 |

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

| Publisher | Subscriber | Discovery | Pairing | Path | TCP | Pin + confirmation | Both directions | Cancel + retry |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Android A | Android B | — | — | — | — | — | — | — |
| Android B | Android A | — | — | — | — | — | — | — |
| iPhone A | iPhone B | — | — | — | — | — | — | — |
| iPhone B | iPhone A | — | — | — | — | — | — | — |
| iPhone 16 | iPad (10th generation) | Pass | Reused OS pairing | Pass | Pass | Pass | Pass | Reconnected after wrong pin |
| iPad (10th generation) | iPhone 16 | Pass | System pairing | Pass | Pass | Pass | Pass | Cancelled and reconnected |
| iPhone 16 | Pixel 8a | No match in passive or active scans | Pixel pairing unsupported | — | — | — | — | — |
| Pixel 8a | iPhone 16 | No Pixel in the system picker | Pixel pairing unsupported | — | — | — | — | — |

Every dash means untested. Record model, OS build, SDK, revision, role,
radio state, mode, bootstrap, pairing persistence, path protection and
evidence, port source, sample count, outcome and redacted failure phase.
Use separate rows for each mode. Never include peer identifiers or secrets.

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

For an engineering control use a separate local harness with generated
data only after independently verifying the same protected NAN path.
Match roles, sizes, device conditions and direction. Investigate median
large-transfer goodput below 70% of that TCP control. No comparable
hardware control was available here. No raw TCP mode ships with the apps.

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
