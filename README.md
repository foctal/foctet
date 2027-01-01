[crates-badge]: https://img.shields.io/crates/v/foctet.svg
[crates-url]: https://crates.io/crates/foctet
[license-badge]: https://img.shields.io/crates/l/foctet.svg

# foctet [![Crates.io][crates-badge]][crates-url] ![License][license-badge]

Transport-agnostic end-to-end encryption for live connections, HTTP bodies,
stored records, and files. Foctet provides authenticated sessions with rekeying,
public-key envelopes, signed records, and encrypted archives with optional
threshold recovery.

Encrypt and decrypt at trusted endpoints to keep plaintext out of relays and
storage services. Applications supply trusted identities, key custody, and
authorization. See the [security model](SECURITY.md) and
[compromise boundaries](docs/security-boundaries.md).

The wire format and APIs may change during `0.x`. See
[compatibility policy](docs/api-stability.md) and [release notes](CHANGELOG.md).

## Connect by public key

Enable `endpoint-lan` for local DNS-SD discovery and authenticated TCP.
Both peers need an independently verified public key and the same 16-byte
namespace. The receiver explicitly authorizes the requester and holds a
receive lease. No account or hosted service is required.

```toml
[dependencies]
foctet = { version = "0.11.0", features = ["endpoint-lan"] }
```

```rust
use foctet::{ConnectionPolicy, Discovery, Endpoint};

let endpoint = Endpoint::builder()
    .identity(identity)
    .namespace(namespace)
    .discovery(Discovery::local_only())
    .policy(ConnectionPolicy::DirectOnly)
    .bind().await?;
let mut connection = endpoint.connect(peer_id).await?;
connection.send_record(b"hello").await?;
```

See the [endpoint examples and network policies](foctet-endpoint/README.md)
and the [FD01 wire contract](docs/discovery-fd01.md). Internet discovery
requires an explicitly configured operator. These features are experimental
and leave facade defaults unchanged.

## Crates

| Crate | Purpose |
| --- | --- |
| `foctet-core` | Framing, cryptography, handshake, rekeying, and replay protection |
| `foctet-discovery` | Portable FD01 discovery, verification and service transitions (`discovery`) |
| `foctet-endpoint` | Direct connections by ID, local and optional remote discovery (`endpoint`) |
| `foctet-http` | HTTP body envelopes and protected request context |
| `foctet-archive` | Single-file, split, and streaming encrypted archives |
| `foctet-transport` | Byte-stream, message, and datagram adapters |
| `foctet-ble` | Experimental Bluetooth Low Energy messages (`ble`) |
| `foctet-nan` | Experimental Wi-Fi Aware streams (`nan`) |
| `foctet-wifi` | Experimental temporary Wi-Fi streams (`wifi`) with optional BLE provisioning (`wifi-ble`) |
| `foctet-wasm` | WebAssembly / TypeScript body and session APIs |
| `foctet-storage` | Native SQL and remote Turso adapters (Rust 1.94) |
| `foctet-storage-wire` | Driver-free signed TEXT records and SQL plans (Rust 1.88) |
| `foctet-p2p` | Authenticated direct TCP and QUIC, LAN discovery, UDP ICE and router leases |
| `foctet-relay` | Real-time E2EE relay and self-hosted mTLS service |
| `foctet-sync` | Encrypted offline fan-out, durable receipts and configurable retention |
| `foctet` | Facade re-exporting the component crates |

The three experimental wireless adapters are native-only. Both endpoints
must pin the other device's identity. Linux builds with native BLE or
temporary Wi-Fi need `pkg-config` and `libdbus-1-dev` on Debian and Ubuntu.

## Quick start

Add these dependencies to `Cargo.toml` to use Foctet with Tokio.

```toml
[dependencies]
foctet-core = "0.11.0"
foctet-transport = { version = "0.11.0", features = ["runtime-tokio"] }
tokio = "1"
```

The initiator returns an authenticated channel over an existing byte stream.

```rust,no_run
use foctet_core::{
    IdentityKeyPair, PeerIdentity, ProductionSessionAuth, RekeyThresholds,
};
use foctet_transport::{TokioTransportBuilder, TokioTransportChannel};

async fn connect<T>(
    stream: T,
    local_identity: IdentityKeyPair,
    peer_public_key: [u8; 32],
) -> Result<TokioTransportChannel<T>, foctet_core::CoreError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    TokioTransportBuilder::new()
        .establish_production_initiator(
            stream,
            RekeyThresholds::default(),
            ProductionSessionAuth::pinned_identity(
                local_identity,
                PeerIdentity::new(peer_public_key),
            ),
        )
        .await
}
```

The peer public key must come from a trusted source. The responder uses
`establish_production_responder` with its own identity and the initiator's pin.
After a restart or failed connection, establish a fresh session; live session
state must not be restored.

## Carrier selection

`foctet_transport::selection::Preference` defaults to `Auto`. Call `dial`
with two lazy dialers for the same authorized route. Each dialer bounds
establishment, authenticates its carrier and returns before circuit
registration or application writes. Auto starts QUIC and attempts TLS/TCP
only for `DialError::Unavailable`. Explicitly classify reachability failures.
Default error conversion is terminal. Treat certificate, ALPN, peer, policy
and unknown errors as terminal. `QuicOnly` and `TlsOnly` never start the
other dialer. The caller separately authorizes any route change.

See the [direct transport guide](foctet-p2p/README.md) and the
[dual relay setup](foctet-relay/README.md#dual-protocol-listener).

For a native client, enable the facade features `p2p-lan-auto`,
`p2p-ice-quion` and `relay-client`. These use Quion 0.4 and muxtls 0.6
from crates.io. No Quinn, relay process or hosted account is required by
this client configuration. Use `transport::native::Client` with a verifying
rustls configuration and an authorized server name. Invoke
`p2p::lan::connect_auto` for signed local listeners or `relay::connect_auto`
for a separately authorized dual relay. Both return the selected protocol
and an end-to-end channel. For ICE, use `p2p::ice::Gathering::connect_quion`
on the nominated UDP path. A failed ICE attempt never chooses a relay.

See [transport feature isolation](docs/testing.md#transport-feature-isolation)
for dependency checks and loopback tests.

## Guides

See [connectivity and asynchronous delivery](docs/ecosystem.md) for service trust boundaries, retention and wire formats.

- [Blind storage with signed records](docs/zero-knowledge-workers-storage.md) and [threshold archive recovery](docs/storage-integration.md#threshold-recovery)
- [Choosing an integration](docs/recommended-deployments.md)
- [Runnable examples](docs/examples.md) and [transport features](docs/transport-matrix.md)
- [HTTP context rules](docs/http-canonicalization.md) and [recipient-key rotation](docs/key-rotation.md)
- [Storage integration](docs/storage-integration.md), [portable TEXT records](docs/worker-databases.md), and [Rust Workers](docs/workers-rs.md)
- [Threat model](docs/THREAT_MODEL.md), [key management](docs/POLICIES.md), and [error handling](docs/error-handling.md)
- [Protocol specification](SPEC.md), [test vectors](test-vectors/README.md), and [running tests](docs/testing.md)

Report suspected vulnerabilities privately using the [security policy](SECURITY.md#reporting-a-vulnerability).

## License

Apache-2.0. See [LICENSE](LICENSE).
