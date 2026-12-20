# BLE device checks

Use two physical devices. Start with one phone and one desktop, swap their
roles, then try two phones. The desktop `ble_echo` example and both mobile
apps run the [same verification workload](../foctet-ble/examples/common/mod.rs).
Build both endpoints from the same revision. Run the commands from the
workspace root with Cargo's default `target` directory.

## Prepare the endpoints

### Desktop

```sh
cargo build -p foctet-ble --features native --locked --examples
target/debug/examples/ble_probe
```

On Windows use the corresponding `.exe` files. Grant Bluetooth access when
prompted. On Linux install `pkg-config` and `libdbus-1-dev` before building.
Check the [platform constraints](ble.md#native-hosts) before trying either
Linux role. In particular, successful advertising on stock Ubuntu 24.04
BlueZ 5.72 can still lead to a rejected OPEN.

### iPhone or iPad

Use Xcode with the iPhoneOS SDK, XcodeGen and a device running iOS 16 or
later. The app links the Rust static library directly. Set the deployment
target for the Objective-C bridge when compiling Rust.

```sh
rustup target add aarch64-apple-ios
IPHONEOS_DEPLOYMENT_TARGET=16.0 cargo build -p foctet-ble --features native \
  --locked --target aarch64-apple-ios --example ble_mobile
xcodegen generate --spec foctet-ble/examples/mobile/ios/project.yml
open foctet-ble/examples/mobile/ios/BLECheck.xcodeproj
```

Select the BLECheck target, choose your development team in Signing &
Capabilities and adjust the bundle identifier if necessary. Select the
physical device and run the Debug scheme. Allow Bluetooth access on the
first attempt. XcodeGen regenerates local project settings, so repeat the
signing selection if you regenerate the project. Rebuild the Rust library
after Rust or Objective-C changes.

### Android

The sample targets arm64-v8a devices on API 23 or newer. Use JDK 17 or 21,
Gradle 8.14.x, Android SDK platform 35, build tools 35.0.0, platform tools
and an arm64-capable NDK. Set `ANDROID_HOME` to the SDK directory and
`ANDROID_NDK_HOME` to the installed NDK directory. The following commands
use a macOS host. On Linux replace `darwin-x86_64` with `linux-x86_64`.

```sh
rustup target add aarch64-linux-android
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/darwin-x86_64/bin"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android23-clang"
cargo build -p foctet-ble --features native --locked \
  --target aarch64-linux-android --example ble_mobile
app=foctet-ble/examples/mobile/android
gradle -p "$app" assembleDebug lintDebug
"$ANDROID_HOME/platform-tools/adb" install -r "$app/build/outputs/apk/debug/BLECheck-debug.apk"
```

Alternatively, open the Android project in Android Studio after building
the Rust library and run the debug app. The Gradle build copies the native
library and compiles the bundled Java bridge. Enable USB debugging on the
test device for installation. Launch **Foctet BLE**. Grant Nearby devices
access on Android 12 or newer. Older versions may require location
permission and enabled location services for scanning. Tap **Start** again
after the permission prompt. Keep the activity in the foreground.

## Run a trial

1. Generate a fresh public pin on each device. The phone generates its first
   pin on launch. Use **New pin** on subsequent trials. On the desktop choose
   one of the following commands. Use a new file outside the repository on
   every run. Leave the process waiting at the prompt.

   ```sh
   target/debug/examples/ble_echo peripheral /tmp/desktop-01.pub
   target/debug/examples/ble_echo central /tmp/desktop-02.pub
   ```

2. Exchange the two **public** pins independently of BLE. In a second
   terminal on macOS or Linux, run `xxd -p -c 32 /tmp/desktop-01.pub` with
   the actual path. In PowerShell use
   `[BitConverter]::ToString([IO.File]::ReadAllBytes($path)).Replace('-', '')`
   with an absolute path. Enter the 64 hexadecimal digits in the phone's
   **Verified peer pin** field. At the desktop prompt type `hex:` followed
   by the 64 digits shown on the phone. A path to the other endpoint's raw
   32-byte public file also works. For two phones, enter each phone's pin
   on the other phone without the prefix. Compare all digits on the two
   displays. Keep pins out of test reports and screenshots.
3. Disable Wi-Fi and cellular data, disconnect other network paths and
   leave Bluetooth enabled. Keep both apps visible. Choose complementary
   roles. Submit the desktop prompt with Enter or use **Start** on the
   phone. Start the peripheral first. Once it shows **Advertising**, start
   the central within 30 seconds. Isolate the intended pair from other
   Foctet advertisers. The example attempts the first matching discovery.
4. Require both endpoints to verify **0, 1,024 and 4,057 bytes** in order
   and show **Orderly close completed**. A probe, discovery or authenticated
   connection alone is insufficient. Record the timing and link counters
   from the central. Record the negotiated Up and Down limits (20 to 244
   bytes per GATT value), GATT operation counts and latencies, and queue
   high-water mark (at most four messages). Compare verified echo times
   separately from discovery and authentication, using the same roles,
   devices, build mode and workload.
5. Repeat with fresh pins and roles reversed. Then enable **Extended** on
   the central or append `--extended` to its desktop command. Require the
   additional **4,096 and 65,536 bytes** to pass in both directions. These
   workloads span multiple messages and can take several minutes. Keep
   both devices awake. Generate new pins after any interrupted trial.

## Failure and recovery checks

| Action | Required outcome |
| --- | --- |
| Change one hexadecimal digit of the expected remote pin | Authentication cannot complete on both sides. No payload is accepted. |
| Deny permission or disable the radio before starting | The attempt fails or the host requests permission. No silent fallback occurs. |
| Start only the central or only the peripheral | The discovery window expires. A fresh attempt can start. |
| Cancel during discovery or transfer, or background the mobile app | The old trial stops. Late callbacks cannot finish a new trial. |
| Power down one endpoint during a transfer | The other endpoint reports a disconnect, failure or timeout. No successful close or automatic resend occurs. |
| Attempt reads and writes from a second central during an active trial | The second central cannot access the reserved connection. The first pair completes. Some hosts stop advertising after OPEN. |
| Restore permission and radio state, then start a new trial | A fresh scan and handshake succeed. No previously queued payload appears. |

A host can take time to withdraw a service. Allow teardown to complete
before retrying. A reused adapter admits a burst of two handshakes and
refills one admission every ten seconds. Record admission failures too.

Repeat with fresh processes and warm reconnects in each direction.
Record the OS, app build, adapter model, roles, negotiated limits, timings
and failures. Count a trial as successful only when both endpoints verify
the complete workload and close cleanly.
