# foctet-p2p

Connect two devices with independently pinned Ed25519 identities over a direct
TCP or QUIC stream. The default client uses Tokio TCP. Start with the
[direct example](examples/direct.rs).

1. Provision the expected peer identity and distribute a fresh `Exchange` to
   both endpoints through a trusted invitation.
2. Sign up to eight concrete IP/port candidates with `advertise`. Exchange
   offers out of band or use `rendezvous` with a pinned signaling service.
3. The dialer calls `connect` with an explicit destination predicate. The
   listener calls `secure` with the same namespace and exchange. Use private
   or loopback candidates only when the application permits those networks.
4. Exchange application records on the returned Foctet channel. On a network
   change, establish a fresh negotiation. `retry_direct` accepts a bounded
   attempt count and an application-supplied interface-change notification.

`bound_socket` supports TCP simultaneous-open attempts on operating systems
that allow port reuse. The observed TCP address belongs to the signaling
connection. For UDP, enable `udp`, bind a UDP socket, and call `udp::discover`
against an authorized STUN server. Sign the resulting candidates with
`udp::advertise`. `udp-quic` adds Quinn TLS with certificate validation and
address retry. With `udp-quion`, call `udp::prepare` on the bound socket, then
pass that same socket to Quion's `Endpoint::client_from_socket` or
`Endpoint::server_from_socket`. Pass the established connection to
`DirectPath::open_quion`. Keep the connection and server UDP driver alive
while using its streams. The [handoff test](tests/quion_handoff.rs) shows both peers.

## Self-hosted signaling

Build with `cargo build -p foctet-p2p --features signaling-server --bin foctet-signald`.
Provision a private file containing 32 random raw bytes as the service identity
seed. Provision its public key to both clients over a trusted channel. The two
arguments following the seed are hex-encoded client Ed25519 public keys.

```sh
foctet-signald 0.0.0.0:7440 service.seed "$PEER_A" "$PEER_B"
```

The service exchanges signed, expiring offers only between the configured pair.
It can observe addresses and suppress negotiations. Application bytes travel on
the established direct socket. TCP and UDP NAT mappings are independent. NAT
success depends on the routers and firewalls at both ends. See the
[coverage and operational limits](../docs/ecosystem.md).

## Quion ICE

Enable `ice-quion` to use `ice::Gathering::connect_quion` with
`ice::QuionRole`. The umbrella feature is `foctet/p2p-ice-quion`.
This choice does not require Quinn. The `ice` feature keeps the Quinn backend.
Both use the same offer format, address policy, STUN demultiplexer and
consent checks. The lower identity supplies a validating client configuration
and expected DNS name. Keep the returned `DirectQuion` alive through the last
authenticated receipt. Dropping it stops the endpoint and ICE driver.
Use a new generation after losing consent or changing networks.

Configure both Quion builders with
`.with_alpn_protocols([ice::QUION_ALPN.to_vec()])`. The transport checks the
configuration before nomination and the negotiated ALPN before opening a
Foctet stream. Quion's packet I/O stays on the nominated socket. Only the
selected address can send or receive QUIC while consent remains valid.

See [transport testing](../docs/testing.md#transport-feature-isolation)
for interoperability checks with aioice.

## Automatic LAN discovery

Enable `lan`. Call `lan::publish` on a bound TCP listener and retain the
returned advertisement while accepting connections. On the other device,
`lan::discover` takes the shared exchange, the publisher's identity, the
local public key, an optional interface IP, and a deadline. Pass its result
to `connect` with the application's address policy. Both devices must
authorize the same exchange out of band.

The original TCP publisher uses DNS-SD service `_foctet._tcp.local.` and refreshes its
signed TCP offer every minute. A wildcard bind enumerates up to eight local
addresses. Supply an interface IP to restrict the multicast scope. Other LAN
participants can read the signed addresses, audience key and exchange ID.
An ICE password is exchanged only through confidential signaling. Local
multicast must be permitted by the operating system and Wi-Fi network.

For certificate-bound discovery, create `lan::Service` from the selected
`Protocol` and exact DER leaf. Use `publish_secure` and `discover_secure`.
QUIC uses `_foctet._udp.local.` and muxtls uses `_foctet._tcp.local.`.
For invitations or cached addresses without multicast, use
`Service::advertise` and `lan::verify`. Both paths require an independently
pinned signing key. Use fresh discovery identities and certificates when
rotating a pseudonym. The DNS-SD instance label alone does not hide reused keys.

With `lan-auto` (facade `p2p-lan-auto`), call `lan::connect_auto` with a
`foctet_transport::native::Client`, a `selection::Preference`, optional
verified QUIC and muxtls profiles, the local identity and a destination
filter. Require the expected peer, exchange and audience when verifying
each profile. Supply a validating rustls config with the server trust
anchor and expected name. A signed fingerprint is an additional check.
The filter must restrict addresses to the interfaces and networks allowed
by your application. Each candidate gets a three-second budget by default.
Set `Client::with_timeout` to change it and impose an overall deadline
when dialing multiple addresses.

Configure QUIC with `lan::QUIC_ALPN` and muxtls with `lan::MUXTLS_ALPN`.
Validate the negotiated protocol on the listener before passing the first
stream to `Service::accept`. See the [socket tests](tests/lan_native.rs).
Keep the channel and transport alive until an authenticated receipt arrives.

For a custom dialer, authorize each address. Configure TLS to check the signed SHA-256
fingerprint and expected service ALPN. Pass the actual negotiated protocol,
remote address and authenticated leaf to `VerifiedService::connect`.
Use `Service::accept` on the listener's ordered stream. This binds the
Foctet handshake to the protocol, exchange and leaf. The application must
obtain these values from its transport and enforce the connection deadline.

## Full-mode UDP ICE and router leases

Enable `ice` for full-mode, non-trickle ICE with one UDP component. Bind
concrete IPv4 or routable IPv6 interface sockets. IPv6 link-local scope
indices are specific to the local host and are excluded from signed ICE offers. Pass them to `ice::Gathering::new`
in preference order with up to four authorized STUN server addresses. Each
socket shares an eight-second gathering budget across servers of its address
family. The generation owns these sockets through gathering, nomination and QUIC. Send
`offer()` through `rendezvous` or a confidential authenticated channel.
Each endpoint calls `connect` concurrently, supplying the peer's offer, its
QUIC TLS configuration and an allowed destination predicate. The lower public
key is the TLS client. Keep the returned `DirectQuic` alive for the session.
Its `remote_address()` reports the nominated peer address.

ICE checks host and reflexive candidates, supports triggered checks and
regular nomination, and learns peer-reflexive candidates from authenticated
checks. After nomination, consent probes use a randomized four-to-six-second
interval and expire after 30 seconds without a valid reply. A network change
requires a new exchange, ICE generation and Foctet handshake. This direct
profile excludes TURN and ICE-TCP. Both backends keep the selected UDP port. See
[RFC 8445](https://www.rfc-editor.org/rfc/rfc8445) and
[RFC 7675](https://www.rfc-editor.org/rfc/rfc7675).

Enable `port-mapping` to map an already-bound IPv4 UDP socket or TCP
listener. Pass `mapping::Lease::udp` or `Lease::tcp` the trusted gateway
IP, authorized methods in preference order, and a finite lease of 60–7200
seconds. PCP, NAT-PMP and UPnP IGD are available. For UDP, obtain the lease
before moving the socket into the ICE generation. Pass the local socket
address and the live mapping’s `external` address to `add_mapped` before signing.
Keep the lease alive, observe `watch()` for changes, and use a fresh offer
when its address changes. Await `close()` to observe router cleanup. If the
process terminates abruptly, the router's finite lease bounds its lifetime.

The facade features are `p2p-lan`, `p2p-ice` and `p2p-port-mapping`.
The native features are independent and opt-in.

## Run the two-device ICE field test

Build the signaling server and the field client from the workspace root.

```sh
cargo build --locked -p foctet-p2p --features ice,port-mapping,signaling-server --bin foctet-signald --example field-ice
```

1. Generate a private 32-byte seed independently for each endpoint and the
   signaling service, for example with `(umask 077; openssl rand 32 > device.seed)`
   in a fresh directory. Run `target/debug/examples/field-ice identity device.seed`
   to obtain its public key. Provision the peer and service pins through a
   trusted channel. Start the service using the command above.
2. The endpoint with the lexicographically higher hex public key serves QUIC.
   Provision its server certificate (DER), matching DNS name, and PKCS#8 DER
   key. Give the other endpoint the trusted certificate. The example accepts
   a single self-signed server certificate with a matching subjectAltName.
3. Generate a fresh shared exchange with `openssl rand -hex 16`. Create a
   config file on each device. Replace the example addresses, keys and
   exchange with values for your network. The bind IP must be assigned to
   this device. Allow the remote LAN or public NAT IPs you expect. An empty
   STUN list is sufficient for a LAN-only run.

```json
{
  "seed": "device.seed",
  "peer": "<64 hex characters>",
  "signaling": "192.0.2.1:7440",
  "signaling_pin": "<64 hex characters>",
  "namespace": "00000000000000000000000000000001",
  "exchange": "<32 hex characters>",
  "bind": "192.0.2.10:0",
  "stun": ["192.0.2.2:3478"],
  "allowed_peer_ips": ["198.51.100.8"],
  "gateway": null,
  "certificate_der": "server.der",
  "server_name": "peer.example",
  "server_pkcs8_der": null
}
```

4. On the QUIC server, set `server_pkcs8_der` to its key file. Run
   `target/debug/examples/field-ice field-ice.local.json` on both devices. Both
   processes print the nominated address and confirm a bidirectional encrypted
   transfer. To exercise port mapping, repeat with a fresh exchange and set
   `gateway` to the IPv4 address of a router you administer. This requests a
   120-second lease, tries PCP, NAT-PMP and UPnP in order, prints the granted
   external address, and requests removal before the example exits.
