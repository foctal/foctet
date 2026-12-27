# foctet-relay

Forward real-time streams between authorized devices. Clients authenticate
the carrier, call `connect` with a tenant identifier, a fresh shared circuit
identifier and peer identity pins, and exchange Foctet application records.
The inner handshake binds the tenant and circuit. The relay has no endpoint
traffic keys or application-content store. Routing IDs, timing, addresses,
volume and connection lifetimes are visible to its operator.

## Self-hosted relay

Build with `cargo build -p foctet-relay --features server --bin foctet-relayd`.
Provision a server certificate with the service DNS name, its private key, and
a dedicated CA for client authentication. Issue each client its own TLS client
certificate and private key. The ACL has one whitespace-separated row per
pair containing a 16-byte tenant ID and two SHA-256 digests of the clients'
leaf DER certificates, each encoded as contiguous hexadecimal digits. Compute
each digest with `openssl x509 -in client.pem -outform DER | openssl dgst -sha256`.
Each tenant and certificate occurs once. Distribute the server trust anchor and
the independent Foctet peer pins to clients.

```sh
FOCTET_RELAY_MONITOR=127.0.0.1:8080 foctet-relayd 0.0.0.0:7441 server.pem server.key clients-ca.pem routes.txt
```

The service uses TLS 1.3 and validates client certificates before allocating a
rendezvous slot. The second endpoint has 30 seconds to join. The loopback
monitor serves `/health` and `/metrics`. Rotate client leaf certificate digests
or remove clients by atomically replacing the route ACL. The service checks the file
every second, cancels outstanding admissions on a change and disconnects
waiting and active circuits for changed or removed pairs. An empty replacement
revokes every pair. Invalid or unreadable files stop the service. Restart to
change the server certificate, private key or trust roots. SIGINT and
Unix SIGTERM stop admission and start bounded draining.

| Environment setting | Default |
| --- | --- |
| FOCTET_RELAY_MAX_CLIENTS | 256 |
| FOCTET_RELAY_TENANT_CLIENTS | 32 |
| FOCTET_RELAY_SOURCE_CLIENTS | 64 |
| FOCTET_RELAY_CERT_CLIENTS | 16 |
| FOCTET_RELAY_TRANSPORT | `dual` with `dual-server`, otherwise `tls` |
| FOCTET_RELAY_IDLE_SECONDS | 120 |
| FOCTET_RELAY_LIFETIME_SECONDS | 3600 |
| FOCTET_RELAY_BYTES | 1 GiB per direction |
| FOCTET_RELAY_BYTES_PER_SECOND | 16 MiB/s per direction |
| FOCTET_RELAY_MONITOR | Disabled |

The [loopback example](examples/relay.rs) exercises an inner session on a
pre-authorized pair. The [daemon test](tests/daemon.rs) provisions a CA and
clients and exercises the mTLS listener. To embed a different carrier, pass
its ordered read/write stream to `connect` and authenticate and authorize both
ends before invoking `forward`. Carrier multiplexing provides independent streams.
A relay restart discards active and waiting circuits. Reconnect using fresh
circuit IDs and pinned handshakes.

## Dual-protocol listener

Build the `foctet-relayd` binary with `dual-server` for Quion on UDP and
muxtls on TCP at the same numeric port. Allow both protocols through the
firewall. This build defaults to `FOCTET_RELAY_TRANSPORT=dual`. Select
`quic` or `muxtls` for a single listener. Explicit `tls` retains the raw
TLS wire format used by the `server` build. Unknown modes fail at startup.
After admission the client has five seconds in total to authenticate,
open the stream and submit its circuit.

Use `dual-client` (facade `relay-client`) for `connect_auto`. Supply a
`foctet_transport::native::Client` with an authorized client certificate,
server trust anchor and service name. Leave ALPN empty and early data
disabled in the input configuration. Both carriers use fresh certificate
authentication. `Preference::Auto` attempts QUIC first, then muxtls only
on a silent UDP timeout. A reply followed by a timeout, certificate or ALPN
error, rejected registration or failed Foctet handshake ends the attempt.
`QuicOnly` and `TlsOnly` select one carrier. Raw TLS requires `connect`.

| Client carrier | TLS ALPN | Stream |
| --- | --- | --- |
| Quion | `foctet-relay-quic/1` | First bidirectional stream |
| muxtls | `foctet-relay-muxtls/1` | First bidirectional stream |

For a custom dialer, use the exported `QUIC_ALPN` and `MUXTLS_ALPN` constants. Validate the
service name and trust anchor and provide an authorized client certificate.
Disable early data. Keep the connection alive and adapt its stream halves
with `foctet_transport::SplitIo::from_split(recv, send)`. Call `connect`
once. Only opposite sides of one tenant and circuit are matched. A second
registration for an active circuit is rejected on either carrier.

During QUIC admission, the relay sends a generic application close without a
reason on rejection. For an unlisted client certificate it waits up to 250 ms
for the first stream to open so the client can receive the close. It reads no
circuit data from that stream. Delivery of the close is best effort. Revoking
an active circuit immediately aborts the connection and discards queued writes.

Source limits count admitted legs across both transports. TCP reserves a
slot before TLS. QUIC performs address validation and handshake admission
inside Quion first, with Retry, a pending-handshake cap and an endpoint
payload budget. Apply infrastructure UDP rate limits before the listener
when exposing it to the public Internet. No relay ACL can revoke a peer's
independent local vault or erase data the peer already received.
