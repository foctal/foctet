# Example Guide

Run commands from the repository root unless a different directory is shown.
Use application-managed identities in production. Examples may generate
ephemeral keys or use fixed test keys.

## Start Here

| Goal | Recommended example | Why start here |
| --- | --- | --- |
| Authenticated end-to-end stream over a single connection | `foctet/examples/secure_channel_tokio.rs` | Smallest authenticated native-handshake example with pinned identities |
| QUIC stream integration with Tokio | `foctet-transport/examples/quinn_split.rs` | Shows the recommended `foctet-transport` builder flow with authenticated per-stream sessions |
| HTTP body encryption with a Rust server | `foctet-http/examples/axum_body_echo_server.rs` and `foctet-http/examples/axum_body_echo_client.rs` | Demonstrates the protected-context API (`*_with_context`) with replay defense |
| Context-bound HTTP encryption with Cloudflare Workers | `foctet-http/examples/workers-echo` plus `foctet-http/examples/workers_echo_client.rs` | Binds routes and request/response correlation and uses Durable Object replay protection |
| Archive/file encryption and split archive roundtrip | `foctet/examples/file_archive_roundtrip.rs` | Shows single-file and split archive creation plus restore |
| Deterministic interoperability fixtures | `foctet/examples/gen_vectors.rs` | Regenerates the repository test vectors |

## Wireless examples

- [BLE](ble-device-checks.md) covers `ble_probe`, `ble_echo` and the mobile apps.
- [Wi-Fi Aware](nan-device-checks.md) covers `nan_probe` and the mobile apps.
  The desktop backend supports diagnostics only.
- [Temporary Wi-Fi](wifi-device-checks.md) covers `wifi_check`, `wifi_mobile`
  and the loopback benchmark `wifi_bench`.

## Direct connectivity field test

Run two ICE endpoints and the pinned signaling service using the
[field test configuration and instructions](../foctet-p2p/README.md#run-the-two-device-ice-field-test).
The example reports the nominated peer address and confirms a bidirectional
encrypted transfer. An explicit gateway enables finite router leases.

## Transport E2EE Examples

### Authenticated native handshake

```bash
cargo run -p foctet --example secure_channel_tokio
```

The peers authenticate with pinned Ed25519 identities before exchanging data.

### Sync variant

```bash
cargo run -p foctet --example secure_channel_sync
```

### Transport-builder integrations

- `foctet-transport/examples/quion_split.rs` (`--features transport-quion`)
- `foctet-transport/examples/quinn_split.rs` (`--features transport-quinn`)
- `foctet-transport/examples/webtrans_split.rs` (`--features transport-webtrans`)
- `foctet-transport/examples/websock_split.rs` (`--features transport-websock-mux`)
- `foctet-transport/examples/muxtls_split.rs` (`--features transport-muxtls`)
- `foctet-transport/examples/udp_datagram_split.rs` (`--features runtime-tokio`) —
  raw-UDP datagrams with the handshake over a TCP control channel + anti-amplification
- `foctet-transport/examples/websock_message_server.rs` (`--features "runtime-tokio transport-websock"`) —
  native raw-WebSocket message responder; counterpart for the browser WASM SDK
  (`foctet-wasm/examples/browser/websocket.html`)
- `foctet-transport/examples/webtrans_datagram_split.rs` (`--features transport-webtrans`) — WebTransport over Quinn
- `foctet-transport/examples/webtrans_quion_datagram_split.rs` (`--features transport-webtrans-quion`) — WebTransport over Quion

Both WebTransport datagram examples authenticate over a bidirectional stream
and exchange encrypted datagrams with `foctet-wasm/examples/browser/webtransport.html`.

Most examples use pinned identities and exchange the Foctet handshake over the
transport. `muxtls_split` instead establishes test sessions in process before
attaching them to streams. See the [transport examples](../foctet-transport/examples/README.md)
for authentication details and server/client commands. Enable the example's
transport feature when running it:

```bash
cargo run -p foctet-transport --example websock_split --features transport-websock-mux
```

> The `transport-websock` feature alone enables the cross-platform raw-WebSocket
> *message* transport (`WebsockMessageTransport`, native + browser). The multiplexed
> byte-stream channel used by `websock_split` requires `transport-websock-mux`.

## HTTP Body Envelope Examples

### Axum

Run the server:

```bash
cargo run -p foctet-http --example axum_body_echo_server --features axum
```

Run the client in another terminal:

```bash
cargo run -p foctet-http --example axum_body_echo_client --features axum
```

Both sides use the protected-context API (`seal_request_with_context` /
`open_request_with_context`): the request metadata (method/path/query/message-id/
timestamp/expiry) is bound into the AEAD and the server enforces single use through
an `InMemoryReplayStore`, so a captured request cannot be replayed (a replay returns
HTTP 409). Swap in a `RedisReplayStore` for multi-instance deployments.

### Cloudflare Workers

Run local Worker development:

```bash
cd foctet-http/examples/workers-echo
npm ci
npx wrangler dev
```

Run the Rust client in another terminal:

```bash
cargo run -p foctet-http --example workers_echo_client
```

This example uses Durable Object replay storage. See the
[Worker README](../foctet-http/examples/workers-echo/README.md) for rejection
and key-rotation tests. Use HTTPS and application authorization when adapting it.

## Archive and File Examples

### File roundtrip

```bash
cargo run -p foctet --example file_archive_roundtrip -- <input_file> <output_dir>
```

- Writes both a single-file archive and a split archive.
- Restores both forms and verifies roundtrip correctness.

### Tokio file roundtrip

```bash
cargo run -p foctet --example file_archive_roundtrip_tokio -- <input_file> <output_dir>
```

## Advanced and Legacy-style Core Examples

- `foctet/examples/e2ee_tokio_stream.rs`
- `foctet/examples/e2ee_tcp_sync.rs`
- `foctet/examples/e2ee_tcp_relay_sync.rs`
- `foctet/examples/e2ee_tcp_relay_tokio.rs`

These remain useful for lower-level experimentation, but new production integrations should generally start with `secure_channel_*` or `foctet-transport`.

## Regenerating Test Vectors

```bash
cargo run -p foctet --example gen_vectors
```

This rewrites the deterministic vectors under `test-vectors/`. Run it only when
intentionally updating the format or fixtures, not as part of routine tests.
