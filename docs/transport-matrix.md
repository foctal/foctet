# Transport support and requirements

All production sessions require pinned peer identity or an explicitly
authenticated outer-channel binding. Any terminal Foctet or backend error
closes the affected channel; retry requires a new authenticated session.

| Adapter | Shape | Delivery contract | Size bound | Control and close contract | Deployment duties |
| --- | --- | --- | --- | --- | --- |
| Tokio/futures byte stream | Reliable ordered bytes | Exact ordered stream | `ProtocolLimits::max_ciphertext_len` | Handshake and rekey share a reliable ordered channel; EOF, ambiguous write, parse, authentication, or sequence failure is terminal | Apply handshake timeout, rate, and concurrency admission limits |
| QUIC/WebTransport bidirectional stream | Reliable ordered bytes | Exact ordered stream per transport stream | Foctet frame limit plus the implementation's stream flow control | One authenticated handshake/control stream per session; reset, stop, or connection close is terminal | Authenticate the QUIC/TLS peer or use pinned Foctet identity |
| [Experimental temporary Wi-Fi v1](wifi.md) | Scoped TCP | One confirmed pinned peer per invitation | Negotiated 4–256 KiB | Pinned handshake, FWIF confirmation, rekey, close and optional verified bulk receipt | Enable `wifi` or `wifi-ble`. [Check each role on hardware](wifi-device-checks.md). |
| [Experimental NAN v1](nan.md) | Reliable ordered TCP | One authenticated and confirmed channel per protected Aware path | Negotiated 4–256 KiB maximum | Pinned Draft v0 stream, automatic rekey, encrypted close | Enable `nan` on the native facade, install the Swift or Java host and [qualify both roles](nan-device-checks.md). |
| [Experimental BLE v1](ble.md) | Ordered messages | One sealed frame per reassembled value sequence | 4,057 application bytes | Pinned hellos, encrypted confirmation, alternating rekey and close | Enable `ble` on the native facade or `native` on `foctet-ble`. Verify complementary roles, permissions and requester isolation on devices. |
| Raw or browser WebSocket message | Reliable ordered messages | One binary WebSocket message per Foctet message; text is rejected | `MessageConfig::max_message_size`, clamped when the backend reports a lower limit | Rekey uses the same reliable ordered message channel; close or ambiguous send is terminal | Bound any application queue; one Foctet session per raw WebSocket |
| Multiplexed WebSocket / muxtls | Reliable ordered bytes per mux stream | Independent ordered byte streams; mux owns fairness | Foctet frame limit and mux limits | Each mux stream carries one Foctet channel; session control must not use a lossy path | Configure bounded stream and connection queues |
| QUIC/WebTransport datagram | Unreliable unordered datagrams | Loss and reorder allowed; duplicates rejected by replay windows | `DatagramConfig::max_datagram_size`, clamped to the backend maximum at construction | Handshake and every rekey require a separate reliable ordered encrypted control channel; connection failure or rekey divergence is terminal | Rely on transport address validation and anti-amplification; reduce the configured size after path-MTU reduction |
| Raw connected UDP | Unreliable unordered datagrams | Loss and reorder allowed; connected socket filters other source addresses | Default `DEFAULT_MAX_DATAGRAM_SIZE`, configurable downward | No control channel is provided; use a separate authenticated reliable ordered channel for handshake/rekey | `new` rejects unconnected sockets. Server/listener handoff must use `new_unvalidated_peer`, which enforces a 3x budget until explicit validation |

## Backend features

All features below are available from both `foctet-transport` and the `foctet`
facade. Native stream adapters use Tokio. No features are enabled by default.

| Feature | Module | Backend | Shapes |
| --- | --- | --- | --- |
| `transport-muxtls` | `muxtls` | muxtls 0.6 | Byte stream |
| `transport-auto` | `native` | Quion 0.4 and muxtls 0.6 | Authenticated single-stream client |
| `transport-websock` | `websock` | websock-proto 0.7.1 | Backend-neutral messages (native/browser/Worker bridges) |
| `transport-websock-mux` | `websock` | websock-tungstenite-mux 0.7.1 | Native byte stream |
| `transport-quinn` | `quinn` | Quinn 0.11 | Byte stream, datagram |
| `transport-quion` | `quion` | Quion 0.4 | Byte stream, datagram |
| `transport-webtrans` | `webtrans` | webtrans 0.8, Quinn backend | Native byte stream, datagram |
| `transport-webtrans-quion` | `webtrans_quion` | webtrans 0.8, Quion backend | Native byte stream, datagram |
| `transport-webtrans-browser` | `webtrans_browser` | Browser WebTransport API | Browser datagram |

The two native WebTransport features are additive: enabling both keeps
`webtrans` on Quinn and exposes Quion through `webtrans_quion`. Applications use
`webtrans::quion::{ClientBuilder, ServerBuilder}` for Quion-backed sessions.

The direct Quion and WebTransport adapters share Quion 0.4. When passing
connections or transport settings across crate boundaries, upgrade direct
dependencies to `webtrans = "0.8"` and `quion = "0.4"` together. For a
Quion-only WebTransport client, disable the default features of `webtrans`
and enable its `quion` feature.
The native LAN, ICE and relay features do not enable WebTransport.

For direct Quion connections, select `quion/rustls-ring` or
`quion/rustls-aws-lc-rs` in the application's dependencies. Foctet enables
Quion's Tokio runtime and datagrams. Keep Quion's server UDP driver alive while using the endpoint; the
[quion_split](../foctet-transport/examples/quion_split.rs) example demonstrates its lifecycle. `QuionDatagramChannel` is an
alias for `SecureDatagramChannel<quion::Connection>`, with async sends and the
shared terminal-error and rekey handling.

## Datagram rules

- A datagram contains exactly one Foctet datagram frame. Fragmentation and
  reassembly are outside the adapter and should be avoided.
- Oversized plaintext is rejected before encryption. A backend-reported smaller
  maximum clamps the Foctet configuration.
- Loss does not advance receiver state. Reordering within the replay window is
  accepted once; duplicates and packets outside the window are rejected.
- Rekey controls never travel on the datagram path. Sender commit, reliable
  control delivery, and key adoption form one fail-closed transaction.
- Applications must stop sending when path MTU shrinks until configuration is
  reduced or the transport reports a usable maximum.

## Server admission

Tokio stream adapters apply the default ten-second Foctet handshake deadline
after opening or accepting the stream. Enable the runtime's time driver.
For a custom deadline, use the `TokioTransportBuilder` methods ending in
`_with_auth_and_timeout`. Bound connection setup and waits for incoming
streams separately. Discard a stream after an incomplete handshake.

Before expensive handshake work, apply both `HandshakeRateLimiter` and
`HandshakeConcurrencyLimiter`. Raw UDP listeners must validate a source address
before lifting amplification limits. A received datagram alone increases the
pre-validation response budget only by the configured factor; it does not
authenticate the peer.
