# Experimental Wi-Fi Aware channels

`foctet-nan` carries small messages and bulk binary records over TCP on a
protected Wi-Fi Aware (NAN) link. The subscriber initiates TCP and Foctet.
The publisher accepts one selected peer. Both must independently pin the
other endpoint's Ed25519 identity. There is no infrastructure network,
relay, BLE, hotspot or Wi-Fi Direct fallback. An authenticated channel can
be treated as a direct path by the application.

## Support and evidence

| Host | Implementation | Qualification |
| --- | --- | --- |
| iOS / iPadOS 26+ | Swift, DeviceDiscoveryUI, WiFiAware, Network.framework TCP | Signed iPhone 16 and iPad (10th generation) verified a paired path, pinned sessions and bulk transfer in both roles. See device checks for failures and scope. |
| Android API 29+ | Java/JNI, per-peer network specifier and one-time link PSK | Pixel 8a completed 400 OS registrations and cancellations. Android-to-Android discovery and protected paths untested. |
| Android API 37+ | Optional PASN PIN pairing and cached verification, then an explicit PSK-protected session data path | Pixel 8a reported no pairing support. Requires compatible chipset, bootstrap, cipher and scoped address support. |
| Apple ↔ Android | Separate PIN pairing probe in both roles | No match in either direction. Pixel 8a on Android 17 (API 37.2) rejected manual and framework-managed pairing registration. Protected shared data path unresolved. |
| macOS / Catalyst | Desktop diagnostics only | SDK 27.3 marks WiFiAware APIs unavailable. |
| Windows / Ubuntu | Portable injected backend, conservative native diagnostics | Rust cross-checks only. No qualified public end-to-end integration. |
| Browser | Facade builds without the native module | No NAN API. |

See [device checks](nan-device-checks.md) for host setup and test coverage.
No device pair is certified. An SDK symbol, a successful probe or a service
match alone cannot establish radio availability or throughput.

## Use

The workspace facade enables `foctet::nan` with feature `nan` on non-Wasm
targets. Direct users can select `foctet-nan` with empty defaults for a
trusted injected backend, `native` for platform integration, or `test-util`
for explicit simulation. No application executor is prescribed. Construction
does no radio work. Install the host and perform any permission, consent and
credential steps before starting discovery.

```rust
use foctet_core::{HandshakeSigner, PeerIdentity};
use foctet_nan::{NanAdapter, NanChannel, NanError, PinnedNanAuth};

async fn open(adapter: &NanAdapter, signer: impl HandshakeSigner + 'static,
              remote: PeerIdentity, subscriber: bool) -> Result<NanChannel, NanError> {
    let auth = PinnedNanAuth::new(signer, remote, "echo/1")?;
    if subscriber {
        let mut scan = adapter.subscribe(Default::default()).await?;
        let hint = scan.next().await?.ok_or(NanError::StalePeer)?;
        adapter.connect(hint, auth, Default::default()).await
    } else {
        let mut listener = adapter.publish(Default::default()).await?;
        listener.accept(auth, Default::default()).await
    }
}
```

Use `NanAdapter::native()?` and await `capabilities()` to check each role and
security mode. Treat unknown support as unqualified. Keep the subscription
alive until selecting its opaque hint. A hint expires with its window and
can be used only once by its issuing adapter or a clone. Selection transfers
the discovery session to the channel. Dropping a listener after acceptance
preserves the link. Calling `listener.close()` revokes it. Start a new trial
for a new connection.

Use `channel.send(bytes).await?`, `channel.recv().await?` or the
`foctet_transport::SecureChannel` trait. Either endpoint can send. Agree on
turns and bound bursts so two writers cannot fill both TCP windows. There
are no independent halves. A successful send indicates local completion.
Require application verification before declaring delivery. Oversized local
input is rejected before sealing and the channel remains usable. Cancellation
of a polled secure operation, ambiguous delivery and protocol failures retire
the session. Read `stats()` for aggregate timing, successful application
bytes, pending polls, completions, largest bridge block and terminal cause.
Subsequent operations return `Closed`. Never replay automatically.

## Profile v1

The experimental label `_foctet-nan._tcp` implies no registry allocation.
Custom `DiscoveryConfig::new` names have one initial underscore, 1–15
lowercase ASCII letters, digits or single internal hyphens with at least one
letter, and exactly `._tcp`. Declare the same service in each host. The
application protocol is 1–64 printable ASCII bytes, compared byte for byte.

The production futures builder uses the existing Draft v0 handshake with a
local signer and independently supplied peer pin, stream 1 and flags 0.
Authentication must yield the expected peer. Core handles ordered framing,
replay and key updates. Each encrypted application frame carries exactly
one APPLICATION_DATA TLV. No extra TCP length prefix is added.

| Byte | Record | Body |
| --- | --- | --- |
| 01 | HELLO from subscriber | ASCII FNAN, version byte 01, u8 service length, service, u8 protocol length, protocol, big-endian u32 receive cap |
| 02 | READY from publisher | Same layout with publisher's local values |
| 03 | DATA | Zero through the negotiated maximum opaque bytes |
| 04 | CLOSE | Empty |
| 05 | CLOSED | Empty |

Both offers must be 4,096–262,144 bytes. The smaller cap wins. After
confirmation, the receiver checks the declared ciphertext length before
reading the body. The limit is the negotiated cap plus 23 bytes (one type
byte, six TLV bytes and a 16-byte tag). The publisher validates HELLO and
flushes READY before returning. The subscriber verifies READY first. Reject unknown types, wrong
states, trailing control bytes and repeated confirmation. A reader receiving
CLOSE sends CLOSED and returns Closed. Concurrent CLOSE is mutual shutdown.
Unexpected EOF is a failure. See [vectors](../test-vectors/nan-v1.json)
and [limits](resource-limits.md).

## Host contract and privacy

An injected `backend::Backend` is trusted to start a fresh generation, retain
the exact peer and path lease and report `Port::verified_path` and
`tcp_ready` only after verifying both. A generic socket is insufficient.
For asynchronous registration, call `Port::defer_registration` during
`Backend::start` before requesting OS discovery. Signal `Port::registered`
on registration or `Port::fail` on error. Android waits for the session
callback and Apple waits for listener or browser readiness within the
discovery window. A successful registration says nothing about
the presence of a peer.

Return promptly from host commands. Complete each operation once on its
original port with the matching ID. An empty read means EOF. Report errors
with `Port::fail`. Revoke native callbacks and close owned resources on stop.
Partial reads and coalescing are supported. A single outstanding 64 KiB
bridge operation provides backpressure below the 2 MiB / 64 descriptor
budget per direction. Apple can additionally hold the initial receive.
One watchdog thread per discovery monitors expiry and path failure. No
per-fragment threads or runtime-specific public handles are required.

Discovery, follow-up hints and OS pairing are outside Foctet authentication.
Keep credentials, keys, names and user data out of discovery. Service
advertisements, signed hello identities, timing and volume can be observable.
This profile provides neither anonymity nor proof of proximity. Use a
trusted separate exchange for peer pins and confidential one-time link
credentials. Keep native identifiers, pins and secrets out of logs.
