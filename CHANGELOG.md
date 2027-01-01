# Changelog

## Unreleased

## [0.11.0]

Upgrade Foctet crates used together from 0.10 to 0.11. Existing Draft v0
sessions and signed P2P offers keep their wire format. Discovery is experimental
and requires matching FD01 support at both endpoints and any discovery service.
The default feature set is unchanged.

### Endpoint and discovery

- Add canonical Ed25519 endpoint IDs and fallible conversions from legacy pins.
- Add portable FD01 records, admission checks and deterministic fixtures in
  `foctet-discovery`. The new discovery profile leaves Draft v0 unchanged.
- Add opt-in direct connections by ID with LAN discovery, explicit operator
  profiles, private contacts and guest confirmation in `foctet-endpoint`.
- Use `endpoint-lan` for local discovery and `endpoint-internet` with an
  authenticated operator profile for Internet connections. Authenticate peer IDs
  independently and keep the receive lease alive through approval.
- Select an eligible source interface using the OS route for each Discovery
  address. Try further DNS answers on TCP reachability failures before TLS.
- Share the STUN time budget across approved servers on the same UDP socket.
  ICE gathering leaves time for the rest of the FD01 negotiation.
- Add P2P offer expiry inspection, single-address UDP preparation and
  pre-signing ICE disclosure checks. Existing signed offers stay compatible.

## [0.10.1]

The public API and Draft v0 wire format are unchanged. Rebuild clients and
relay services to pick up the transport fixes.

- Require Quion 0.4.1 for native QUIC and the Quion WebTransport adapter.
  This includes Windows UDP receive fixes for unreachable peers and oversized
  datagrams on shared sockets.
- Signal a generic QUIC close when the relay rejects a connection before
  forwarding. Keep immediate aborts for active circuits on revocation.
- Preserve the original Bluetooth radio failure when an outstanding GATT
  reply is cancelled during teardown.
- Wait for Windows Wi-Fi Direct publisher shutdown and allow pending native
  cleanup to finish before releasing the WinRT apartment.
- Wait for bounded backend cleanup on explicit Wi-Fi channel close, including
  after a cancelled operation or a failed close exchange.

## [0.10.0]

Upgrade Foctet crates used together from 0.9 to 0.10. The Draft v0 wire
format is unchanged. The new LAN and relay transports require matching
carrier support at both endpoints.

### Transports

- Enable `transport-auto` for Quion over UDP with muxtls over TCP as a
  fallback on an unavailable path. Authentication and policy failures end
  the attempt. Use `QuicOnly` or `TlsOnly` to require a single carrier.
- Enable `p2p-lan-auto` for [signed LAN discovery](foctet-p2p/README.md#automatic-lan-discovery)
  that binds the protocol, listener address and certificate to the offer.
- Enable `p2p-ice-quion` to run Quion on the nominated UDP socket with
  explicit ALPN and ICE consent checks. Keep `p2p-ice` to use Quinn.
- Enable `relay-client` and build `foctet-relayd` with `dual-server` for
  [mutually authenticated QUIC and muxtls](foctet-relay/README.md#dual-protocol-listener)
  on the same port. The `server` build continues to serve raw TLS.

### Upgrade notes

- Applications that pass transport types to Foctet should update Quion
  from 0.3 to 0.4, muxtls from 0.5 to 0.6, webtrans from 0.7 to 0.8
  and websock to 0.7.1. Direct and WebTransport adapters share Quion 0.4.
- Tokio handshakes with explicit authentication settings now time out
  after ten seconds by default. Enable the Tokio time driver. Use the
  builder methods ending in `_with_auth_and_timeout` to select another limit.
- Relay operators can revoke access by atomically replacing the route ACL.
  Changed or removed pairs lose waiting and active circuits. An empty file
  revokes all pairs. An invalid or unreadable file stops the service.
- The Worker storage tests use mysql2 3.27. Applications supplying a mysql2
  connection should upgrade to at least 3.25.0 for GHSA-f763-mv98-7rv9.

## [0.9.0]

Upgrade Foctet crates used together to the 0.9 series. The Draft v0 wire
format is unchanged. The new wireless profiles are experimental and require
matching versions at both endpoints.

- Add three native transports with pinned peer identities.
  Enable [BLE](docs/ble.md) with `ble`, [Wi-Fi Aware](docs/nan.md) with
  `nan`, or [temporary Wi-Fi](docs/wifi.md) with `wifi`. Use `wifi-ble` to
  exchange Wi-Fi invitations over BLE. Check device support before deployment.
- Add `AsyncSecureChannel::recv_tlvs_for` to enforce the expected application
  stream ID and flags on incoming frames.
- Use `netdev` for LAN address enumeration. Linux builds with native BLE
  or temporary Wi-Fi require `pkg-config` and the D-Bus development headers.
- Require `serde_json` 1.0.157 or later for storage adapters that decode
  JSON. Update Rust and npm lockfiles to address dependency advisories.
- Bind the WASM browser example server to `127.0.0.1` so it only accepts
  local connections.

## [0.8.0]

- Update the native adapters to Quion 0.3.1, muxtls 0.5, webtrans 0.7 and
  websock 0.7. Applications passing backend connections, streams or
  configuration into Foctet must use matching crate versions. Quion can adopt
  the bound UDP socket used for discovery. WebSocket mux stream resets now
  surface as I/O errors. Foctet frame and handshake encodings are unchanged.

- Add opt-in direct connectivity, relayed streams and asynchronous device
  delivery through the `p2p`, `relay` and `sync` features. Direct connectivity
  includes signed DNS-SD offers, UDP ICE and finite IPv4 router leases.
- Add self-hosted signaling, relay and mailbox services. Offline delivery uses
  signed device directories, multi-recipient encrypted archives and durable
  receipts. Existing frame and archive formats keep their wire versions.
- Schedule Workers Durable Object replay cleanup at the protected message's
  absolute expiry. Keep SQLite in-memory stores alive between requests and
  support Windows file paths in the sync gateway examples.

## [0.7.0]

### Security and compatibility

- Byte streams, reliable messages and datagrams now have separate authenticated
  frame profiles and nonce domains. Version 0.6.0 could reuse an AEAD nonce
  when two shapes shared a traffic key, stream ID and sequence number. Upgrade
  both peers together and establish new sessions. Message and datagram frames
  are incompatible with 0.6.0. The byte-stream encoding is unchanged.
- WASM rekey messages now travel inside authenticated reliable-message frames,
  including when application data uses datagrams. Pass the bytes returned by
  `prepareRekey()` directly to the peer's `handleControlMessage()` over a
  reliable channel. Bare in-session rekey messages are rejected.
- Session-backed byte-stream endpoints claim their send domain once. Key
  installation rejects rollback and unrelated sessions. Handle the new
  `Result` from `install_active_keys`. Updating limits preserves replay state.
- Bound archive and body-stream decoding before allocation, account for split
  parts in the aggregate archive limit, and reject trailing manifest/header
  bytes. Archive operations can return `ArchiveError::RandomSource`.
- Update locked SQLite, URL and heapless dependencies for published advisories.

### Changes

- `send_tlvs` writes the supplied records directly. Callers that manually
  unwrapped a second application-data record should remove that workaround.
- Tokio production handshake helpers use a ten-second default deadline. Native
  transport builders, rekey operations and WASM constructors return errors if
  the platform random source fails. Update exhaustive matches for
  `CoreError::RandomSource`. Rust callers of WASM constructors must
  handle the new result. Legacy infallible core constructors remain available.
- Enable `foctet/threshold` for signed Shamir archive recovery. Persist a
  `RecoverySet` with `to_bytes`, and distribute shares encrypted to individual
  custodians using `RecoveryShare::seal_for_custodian`.
- The Workers KV example stores signed, revision-bound records and verifies
  the trusted writer and expected revision on the client.

## [0.6.0]

### Security

- Remove `Clone` from `MessageEndpoint`, `DatagramEndpoint`, `FoctetFramed`,
  and `FoctetStream`. Cloning live sequence state could reuse an AEAD nonce
  with the same traffic key and fork replay protection. Share a single endpoint
  through synchronization instead; never duplicate or restore live session state.
  Compile-fail tests enforce this security-related API removal.
- Bound TLV sequences to 4,096 records and 16 MiB plus one record header,
  including unknown and empty records. Validate complete batches before copying
  values and allocate encoding/decoding output once. Oversized sequences now
  return `TlvTooLarge`; ordinary wire encodings and fixed vectors are unchanged.
- Refresh locked dependencies to include available security fixes.

### Added

- WebSocket adapters use websock 0.6.1 components. The message adapter depends
  on the backend-neutral `websock-proto` interface, preserving connection trait
  identity and supporting workers-rs socket bridges.
- Portable `AsyncTextStore` and a `TextDriver` bridge with non-`Send` futures for
  request-scoped database connections, including drivers on workers-rs sockets.
- Optional `foctet-storage-wire/workers` adapters for D1 and remote libSQL over
  Fetch, with bounded responses, cancellation, timeouts and redirect rejection.
- Streaming input limits in the workers-rs HTTP opener and Durable Object replay
  handler, enforced before accumulating oversized bodies.
- Detached ciphertext signatures and signed storage-record APIs with independently
  pinned writer verification.
- Signed HTTP bodies and a signed-chunk API, signed single/split archives,
  bounded-memory `FOCTETFS` file streams, and optional threshold archive recovery.
- `foctet-storage`: native SQLite, PostgreSQL, MySQL and MariaDB adapters, an
  optional remote Turso/libSQL Hrana adapter, conditional updates and atomic replay
  storage. This crate requires Rust 1.94; existing cryptographic and transport
  crates retain Rust 1.88.
- `foctet-storage-wire`: portable signed TEXT encoding and parameterized SQL plans
  for libSQL and MySQL-compatible drivers, also exposed through the optional
  `foctet::storage_wire` facade. This crate supports Rust 1.88 and WebAssembly.
- JavaScript storage adapters for libSQL-web and mysql2 connections, with
  TypeScript declarations, bounded text records and `bigint` revisions.
- WASM signing, signed-record verification, `SignedObject.toStorageText()` and
  `openSignedTextStorageRecord` APIs.
- Database/runtime conformance tests, signed-format vectors, parser fuzz coverage
  and checks that distributed crate fixtures match canonical vectors.
- Crate-local protocol vectors for running the facade's tests without the
  workspace checkout, and license texts in every distributed Rust crate.

### Changed

- `HttpStreamOpener` borrows its replay store and has lifetime/store type
  parameters. Request construction validates the header; replay state is consumed
  after the first authenticated chunk. Replay errors can therefore arise when
  opening that chunk. Keep the store alive for the opener's lifetime. Response
  openers use the default store type without retaining a store. Stream-reader
  errors are terminal.
- `ArchiveBuildSecrets` implements `Drop` and redacts secrets in `Debug` output.
  Code that moved fields out of this struct must borrow them or explicitly clone
  a required value.
- `ArchiveError` adds `Io` and `Stream` variants; update exhaustive matches.
  `ArchiveError`, `HttpSealer`, and `AxumSealer` no longer implement `UnwindSafe`
  or `RefUnwindSafe`. Downstream panic boundaries that capture these types must
  be reviewed; a caught panic does not make partially used cryptographic state
  safe to resume.
- HTTP body replacement removes obsolete framing headers. Additional bound
  headers cannot include rewritten content type/framing fields or the
  `x-foctet-*` namespace.
- Native-only archive property tests and filesystem APIs are excluded from
  WebAssembly targets. The archive crate's applicable targets compile for WASM;
  this does not imply filesystem support in browsers.

### Security

- Redact session ratchet roots in `Debug`, including nested transport diagnostics.
  Erase ephemeral secrets on terminal closure and guard temporary DH/root values
  across fallible rekey preparation.
- Close the paired session on terminal receive failures, including malformed
  control messages, TLV failures, and EOF in secure channels. A closed session
  cannot continue receiving through a transport that still holds shared keys.
- Reject authenticated non-increasing sequences in reliable stream/message
  adapters; datagram reordering remains supported. Replay bitmap shifts now
  reuse their allocation.
- Use constant-time all-zero X25519 shared-secret validation. Document
  ciphertext-only breach protection separately from recipient-key compromise
  and retained session keys.
- Require a trusted peer pin or authenticated channel binding for default
  authenticated sessions; arbitrary self-signed peers are rejected.
- Use strict Ed25519 verification and verify pinned writers before opening signed
  records, bodies and archives.
- Harden replay expiry, streaming finalization, terminal failure handling,
  parser/response limits and cleanup of owned secret/plaintext buffers.
- Validate database dialects, transactional MySQL/MariaDB storage engines and
  remote response shapes. Update dependencies and remove the obsolete advisory
  exception.

### Upgrade notes

Existing body, archive and frame vectors remain byte-compatible. New signed APIs
and formats do not automatically authenticate existing unsigned data or provide
an unsigned fallback. Applications must provision trusted writers and expected
revision checkpoints, and establish the provenance of historical data before
re-encrypting or signing it. Do not treat arbitrary database responses as trusted
history. Keep tenant/object identity canonical and authenticated.

The portable TEXT adapter uses a separate table from the native binary adapter.
Apply schema migrations explicitly and preserve existing data. Use authoritative
reads for freshness-sensitive operations; cached or replicated reads require an
application policy that accounts for staleness. Neither dependency upgrades nor
SQL compare-and-swap establish trusted freshness on their own.

See [storage integration](docs/storage-integration.md),
[portable TEXT storage](docs/worker-databases.md) and
[API stability](docs/api-stability.md) for API selection and compatibility policy.
