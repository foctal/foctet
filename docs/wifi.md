# Temporary Wi-Fi channels

`foctet-wifi` is experimental. See the [device checks](wifi-device-checks.md)
before choosing a platform or host method. It establishes one pinned Foctet
session on TCP for one invitation. There is no discovery on the ordinary LAN,
internet requirement, relay, automatic bearer selection or session migration.
Apple peer mode uses Bonjour and needs separate isolation controls.

Enable `wifi` on `foctet` for `foctet::wifi` or `wifi-ble` for the additional
BLE adapter. Both are native-only facade features. The standalone crate has
empty defaults. Use `native` for the supplied backends and add `ble` for the
optional provisioning protocol. The portable API uses futures I/O. Keep
`test-util` out of applications.

## Establish trust and choose roles

Enroll the expected Foctet public key on each device through an independently
verified channel. Protect the local signing key. A device label, discovery
hint, network name, passphrase or service match never verifies identity.
Show the expected peer and warn that joining can interrupt the existing
Wi-Fi connection. Obtain explicit user approval before starting either side.
Use `WifiAdapter::capabilities` for a dry probe. Available means the adapter
can try. Check permission, hardware, policy and band again during acquisition.

Choose the BLE role independently of the Wi-Fi role. The host listens
on TCP and the station dials and initiates Foctet. Either party can send
first. In Apple peer mode choose one listener and one browser. Run both
endpoints concurrently in the foreground.

## Minimal secure exchange

Use `ble::pinned(local_signer, verified_peer, bulk::PROTOCOL)` on each side.
Use its first result with `BleAdapter::connect` or `BleListener::accept`
and pass the live BLE channel and second result to the matching function
below. This example sends from an iPhone station to an Android host. The
application has already approved the switch and authenticated both BLE peers.

```rust
use foctet_ble::BleChannel;
use foctet_wifi::{ble, bulk, HostConfig, HostMethod, PinnedWifiAuth,
                  WifiAdapter, WifiError};
use futures_lite::io::{AsyncRead, AsyncWrite};

async fn receive_on_host(radio: &WifiAdapter, mut control: BleChannel,
                         pins: PinnedWifiAuth, sink: &mut (impl AsyncWrite + Unpin),
                         quota: u64) -> Result<(), WifiError> {
    let listener = radio.host(HostConfig::new(HostMethod::AndroidLohs), pins).await?;
    let invitation = ble::provide(&mut control, listener).await?;
    control.close().await.map_err(WifiError::Ble)?;
    let mut session = invitation.accept().await?;
    bulk::receive(&mut session, sink, quota).await?;
    session.close().await
}

async fn send_from_station(radio: &WifiAdapter, mut control: BleChannel,
                           pins: PinnedWifiAuth, source: &mut (impl AsyncRead + Unpin),
                           length: u64) -> Result<(), WifiError> {
    let offer = ble::request(&mut control, &pins, &[HostMethod::AndroidLohs]).await?;
    control.close().await.map_err(WifiError::Ble)?;
    let mut session = radio.join(offer, Default::default(), pins).await?;
    bulk::send(&mut session, source, length).await?;
    session.close().await
}
```

See the [shared trial](../foctet-wifi/examples/common/mod.rs) for a complete
bidirectional example. Keep the same signer and pin across both handshakes.
Provisioning uses `foctet-wifi-bootstrap/1`. BLE closes after the receipt.
A new Wi-Fi handshake and encrypted confirmation must succeed before delivery.

For another confidential, replay-protected channel create `PinnedWifiAuth`
with the same local signer, remote pin and application protocol. Bind each
operation to that channel's live authenticated peer.

1. The station creates `Request::new(&auth, peer, &[method])` and sends
   `request.encode()`. Keep that specific request alive.
2. Bind the listener before returning `listener.take_offer(peer, &request_bytes)`.
3. The station consumes `request.import(peer, &offer_bytes)` and sends
   `offer.receipt()`. Drop temporary secret buffers immediately.
4. Run `listener.accept(peer, &receipt)` and `radio.join(offer, config, auth)`
   on opposite endpoints. Close provisioning after delivery of the receipt.

This boundary trusts the caller to supply authenticated identities and
protect the bytes. Never construct a peer from untrusted input. Do not
persist offers or put them in logs, command arguments, URLs, screen captures
or a clipboard. Rust zeroizes owned provisioning buffers. OS configurations,
native strings, Bluetooth stacks and transport buffers can retain copies.

## Wire contract

The [v1 vectors](../test-vectors/wifi-v1.json) use synthetic values. Integers
are unsigned big-endian. Text is an exact byte string prefixed by a u8 size.
Protocol IDs are 1–64 printable ASCII bytes. Reject trailing data.

- Provisioning is at most 512 bytes per message and must fit the BLE channel.
  Prefix each message with `FWBO`, version 1 (u8), kind (u8) and a random
  16-byte request ID. Request (1) carries protocol and u16 method mask.
  Offer (2) carries a new 16-byte attempt ID, protocol, method (u8), lifetime
  (u16 seconds), security (u8), SSID, passphrase and endpoint. Receipt (3)
  echoes the attempt ID. Reject (4) carries one reason byte (unavailable,
  denied, busy or incompatible, numbered 1–4).
- Methods 1–5 are Android LOHS, Android GO, Windows GO, Ubuntu AP and Apple
  peer. Mask bit zero designates method 1. AP security 1 requires WPA2
  Personal, a 1–32 byte UTF-8 SSID without NUL and an 8–63 byte printable
  passphrase. A transition AP must support WPA2. Standalone WPA3 is reserved.
  Address tags 1 and 2 precede raw IPv4 or IPv6 and a nonzero u16 port.
  Interface scope is local to the station. Apple peer uses security 3, two
  empty strings and tag 3 with a 32-character lowercase hex service instance
  under `_foctet-wifi._tcp`.
- Foctet stream 1, flags zero, carries exactly one APPLICATION_DATA TLV per
  application frame. HELLO (1) and READY (2) carry `FWIF`, version 1, request
  and attempt IDs, method, protocol and u32 receive cap. DATA (3) follows
  confirmation. CLOSE (4) and CLOSED (5) have empty bodies. Simultaneous
  CLOSE is allowed. Native Foctet key updates remain active.
- `foctet-wifi-bulk/1` uses DATA bodies. BEGIN (1) supplies a random
  16-byte transfer ID and u64 length. ACCEPT (2) or REJECT (6) echoes
  the ID. CHUNK (3) holds one or more bytes. END (4) and COMPLETE (5)
  carry ID, u64 count and 32-byte BLAKE3 digest. Require exact length,
  sink flush and matching COMPLETE. A transfer of length zero has no chunks.
  The caller owns durable commit, rollback and filenames.

## Limits and recovery

The host binds before issuing credentials. A single candidate can consume
the attempt. The per-adapter handshake limit is one concurrent, burst two,
six per minute. Retain the adapter to retain its limits. The host lifetime
starts at readiness and the station lifetime at request creation (1–120 s,
default 90 s). Neither clock depends on wall time. Preparation, consent,
addressing, TCP dial, authentication and confirmation have respective limits
of 30, 60, 30, 10, 15 and 5 seconds, bounded by the invitation. Close and
native cleanup each have a five-second budget. Explicit channel close waits
for backend cleanup even after a cancelled operation or failed close exchange.
The original exchange error takes precedence over a cleanup error. Dropping
the channel starts cleanup without waiting. A confirmed stream can outlive
the invitation.

Negotiate 4–256 KiB DATA (64 KiB default). Bulk chunks lose one byte for
type. One outstanding bridge operation uses up to 64 KiB. Progress resets
the default 30 s stall timer. There is no whole-object allocation. Check
`stats()` before close for local durations, counters and maximum bridge
block. This does not measure total memory. The optional
`bulk::send_with_progress` and `bulk::receive_with_progress` callbacks
receive cumulative bytes per chunk. Keep callbacks nonblocking and throttle
UI updates. Only a successful result confirms the transfer.

`WifiStats::path_evidence` reports the native observation. `ScopedNetwork`
identifies scoped TCP, `NewWifiRoute` an on-link change with redacted
metadata. `ApplePeerEligible` and `ApplePeerLinkLocal` distinguish an
eligible Apple path from one with a link-local peer address. Neither value
proves the physical bearer. Injected backends default to `Unknown`.

A local oversize error before sealing and a clean quota refusal allow
another turn. Other bulk failures retire the channel. Check `stats().terminal`
for the cause.

Stop on denial, lost path, expiry, mismatch, cancellation, uncertain I/O or
missing COMPLETE. Explicitly close both peers or drop the owning future,
listener or channel to start cleanup. Wait for release before retrying.
Reauthorize a fresh attempt and never automatically replay an uncertain
write. Keep both mobile apps awake in the foreground. Closing releases the
app's reservation or connection. OS-managed state and automatic reconnection
may outlive the app.

## Platform integration

- Android 29+ needs Wi-Fi and network state/change permissions and INTERNET
  for local sockets. Request location with services enabled on older releases,
  Nearby Wi-Fi Devices on 33+ and local network access on 37+ as applicable.
  Include Bluetooth permissions for BLE. Follow the demo manifest and install
  the Java bridge. LOHS retains a potentially shared reservation. Configured
  LOHS uses the public passphrase builder from SDK 36.1+. GO checks ownership
  and uses the actual group interface. The station scopes the socket through
  its requested Network. No process-wide binding or tethering is needed.
- iOS requires a signed Hotspot Configuration and Access Wi-Fi Information
  target, Bluetooth usage text for BLE, and local network usage text.
  Install the Swift callback at launch. Use joinOnce in the foreground.
  Current-network metadata can be redacted. In that case the station requires
  a newly observed on-link address on a single Wi-Fi interface after applying
  the configuration, pins the connection to that interface and still verifies
  the peer. This evidence cannot identify a radio by SSID. Sleep, suspension
  or backgrounding can end the association. The app never deletes saved
  networks or forces the previous network back.
- macOS station mode uses Core WLAN to associate with a single matching
  WPA2 network. Grant the signed app location, local network and Bluetooth
  access where required. Sandboxed apps need client and server networking.
  If Wi-Fi metadata is unavailable, the station cannot verify the path.
  Inspect preferred networks after testing. The bridge never edits their order.
- Both Apple platforms require an explicit `allow_apple_peer` opt-in on
  both ends for Network.framework peer mode. Declare the Bonjour type
  above. The OS can choose infrastructure Wi-Fi. Only Wi-Fi or other
  non-cellular paths are admitted and a direct radio link cannot be attested.
  Use isolated devices. Strict policy returns `PathUnverifiable`.
- Windows uses a WinRT legacy group owner and a temporary Native Wi-Fi
  station profile. Use one adapter. Check location privacy, existing Mobile
  Hotspot use and inbound firewall policy. Do not enable sharing, turn off
  the firewall or displace a user hotspot. Check the actual Public profile
  before relying on inbound TCP.
- Ubuntu needs NetworkManager, D-Bus permissions, one disconnected managed
  Wi-Fi interface, AP capability for hosting and disabled forwarding.
  NetworkManager receives the PSK in a volatile profile bound to the
  D-Bus client. A secret agent must not prompt again for the invitation.
  The AP uses scoped IPv6 link-local without DHCP, routing or DNS.
  Some stations require a [separate DHCP-only service](wifi-device-checks.md#desktop)
  before the OS delivers a usable link. The station can use DHCP for an
  IPv4 offer without accepting a default route or automatic DNS.
  With `Prefer5GHz`, set `HostConfig::ubuntu_5ghz_channel` only when the
  operator has verified a suitable primary channel. Leaving it unset lets
  NetworkManager choose. The OS controls whether transmission is permitted.

Linux and Windows scope IPv6 link-local sockets to the local interface
index and exclude tentative, duplicate and deprecated IPv6 addresses.

Use `SystemDefault` for an automatic band. `Prefer5GHz` requests a band
where the backend can select it. `Require5GHz` fails without positive local
band evidence. A request alone never establishes the observed band. Retry a
radio rejection only with a new lease and a newly authorized invitation.
