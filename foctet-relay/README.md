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
monitor serves `/health` and `/metrics`. Refresh certificates or remove a
client by updating the configuration and restarting the service. SIGINT and
Unix SIGTERM stop admission and start bounded draining.

| Environment setting | Default |
| --- | --- |
| FOCTET_RELAY_MAX_CLIENTS | 256 |
| FOCTET_RELAY_TENANT_CLIENTS | 32 |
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
