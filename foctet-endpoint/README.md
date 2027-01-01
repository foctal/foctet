# foctet-endpoint

A Tokio owner for authenticated direct connections. Use the `foctet` facade's
`endpoint-lan` feature or the standalone crate's `lan` feature. The base crate
supports explicit local bootstrap hints. No feature starts a listener or an
external registration.

| Facade feature | Crate feature | Capability |
| --- | --- | --- |
| `endpoint` | Default | Direct TCP with explicit local bootstrap hints |
| `endpoint-lan` | `lan` | Discover a peer by ID using DNS-SD |
| `endpoint-internet` | `internet` | WSS discovery, public TCP and STUN-assisted UDP punching with Quion |
| `endpoint-ice-quion` | `ice-quion` | Opt-in ICE with Quion and consent checks |
| `endpoint-nearby` | `nearby` | Bootstrap from authenticated BLE, Wi-Fi or NAN channels |
| `endpoint-full` | All features | All direct connection options |

For portable FD01 records and validation, including WebAssembly, use the
`discovery` facade feature or `foctet-discovery` directly.

## Identity and LAN

```rust
use foctet_endpoint::{EndpointId, IdentityKeyPair};
let key = IdentityKeyPair::try_generate()?;
let text = key.endpoint_id().to_string();
let pin: EndpointId = text.parse()?;
assert_eq!(key.endpoint_id(), pin);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Distribute the public ID through a trusted contact channel. Persist the signing
identity using an application keystore. The following example uses two owners to
illustrate each side. For a real LAN run, place each owner on a different machine.

```no_run
use foctet_endpoint::*;
# async fn pair(alice:IdentityKeyPair,bob:IdentityKeyPair,ns:[u8;16])->Result<()> {
let a = alice.endpoint_id();
let b = bob.endpoint_id();
let sender = Endpoint::builder().identity(alice).namespace(ns)
    .discovery(Discovery::local_only()).policy(ConnectionPolicy::DirectOnly)
    .bind().await?;
let receiver = Endpoint::builder().identity(bob).namespace(ns)
    .allow_peer(a).bind().await?;
let lease = receiver.listen().await?;
let (mut outbound, mut inbound) = tokio::try_join!(
    sender.connect(b),
    async { receiver.accept().await?.approve().await }
)?;
outbound.send_record(b"hello").await?;
assert_eq!(inbound.recv_record(5).await?, b"hello");
inbound.send_record(b"received").await?;
assert_eq!(outbound.recv_record(8).await?, b"received");
outbound.close().await?;
inbound.close().await?;
lease.close().await?;
sender.close().await;
receiver.close().await;
# Ok(()) }
```

Run `cargo run -p foctet-endpoint --features lan --example lan -- receive`
and the same command with `send` on the other host. Exchange and verify the
displayed ephemeral IDs. Enter the sender ID at the receiver first, wait for
`ready`, then enter the receiver ID at the sender. Both report the verified
byte count. Set `FOCTET_SOURCE` to an explicitly approved local interface IP
on hosts with virtual Ethernet. The example never needs a remote address.

LAN discovery uses multicast DNS. The receiver needs inbound TCP access to
two ephemeral ports, one for negotiation and one for application data.
Discovery can succeed even if the host firewall blocks TCP. If a Windows
receiver is visible but the sender returns `DirectUnavailable`, check the
active network profile and inbound rules for the receiving application.

## Private contacts

Provision a fresh pair-specific secret over an already confirmed channel.
Retain the keys and secret under the same revocable contact authority.

```no_run
use foctet_endpoint::*;
# async fn private(key:IdentityKeyPair,ns:[u8;16],peer:EndpointId,secret:[u8;32])->Result<()> {
let endpoint = Endpoint::builder().identity(key).namespace(ns)
    .allow_private(peer, secret)?.bind().await?;
// Incoming and outgoing discovery for this pin use the private room.
let lease = endpoint.listen().await?;
let mut connection = endpoint.connect(peer).await?;
connection.close().await?;
lease.close().await?;
endpoint.close().await;
# Ok(()) }
```

For send-only contacts pass `ConnectOptions::default().private(secret)?` to
`connect_with`. A private locator changes each minute. It does not hide the
pair from the operator.

## Guest invitation

Use independent ephemeral keys. Deliver the exported card confidentially.
Compare all 16 authenticated comparison bytes independently at both ends.
Declining or losing the reservation requires a fresh invitation.

```no_run
use foctet_endpoint::*;
# async fn receive(ns:[u8;16],display:impl Fn(&str),compare:impl Fn([u8;16])->bool)->Result<()>{
let (receiver, card) = Endpoint::builder().namespace(ns).invite().await?;
let lease = receiver.listen().await?;
display(&card.export());
let pending = receiver.accept().await?;
if !pending.comparison().is_some_and(compare) {
    pending.reject();
    return Err(Error::PolicyDenied);
}
let mut connection = pending.approve().await?;
// Complete the application exchange while the endpoint owner remains alive.
connection.close().await?;
lease.close().await?;
receiver.close().await;
# Ok(()) }
```

```no_run
use foctet_endpoint::*;
# async fn send(ns:[u8;16],text:&str,now:u64,compare:impl FnOnce([u8;16])->bool+Send+'static)->Result<()>{
let card = GuestCard::import(text, [0; 16], ns, now)?;
let peer = card.receiver();
let sender = Endpoint::builder().namespace(ns).guest()?.bind().await?;
let options = ConnectOptions::default().guest(card, move |code| async move { compare(code) });
let mut connection = sender.connect_with(peer, options).await?;
connection.close().await?;
sender.close().await;
# Ok(()) }
```

## Self-hosted service

Enable `internet`. Import the profile ID, namespace, version, DNS host, service
signing pin and any approved STUN sockets from authenticated configuration.
Use a dedicated operator key. The public WebPKI chain and signed service
challenge must both verify. No service is provisioned by this crate.

```no_run
use foctet_endpoint::*;
# async fn remote(key:IdentityKeyPair,peer:EndpointId,operator:[u8;16],host:&str,ns:[u8;16],pin:ServicePin,stun:std::net::SocketAddr)->Result<()>{
let profile = DiscoveryProfile::new(operator, ns, 1, host, 443, pin)?
    .with_stun(&[stun])?;
let endpoint = Endpoint::builder().identity(key).namespace(ns)
    .discovery(Discovery::self_hosted(profile)).scope(Scope::InternetDirect)
    .policy(ConnectionPolicy::DirectOnly).bind().await?;
let mut c = endpoint.connect(peer).await?;
c.close().await?;
endpoint.close().await;
# Ok(()) }
```

A receiver must additionally set `remote_presence(true)`, authorize its peer,
and retain the lease from `listen`. Use `Scope::Auto` to defer remote dialing
until local discovery fails. A successful local job does not affect an existing
independently authorized remote listener. `set_scope` interrupts all jobs and
requires a new receive lease.

## Network policies

Without a service profile, the default scope is `LocalOnly`. Installing a
profile selects `InternetDirect` by default. Use `ConnectOptions::scope` to
narrow an individual dial. To stop all remote work, await
`endpoint.set_scope(Scope::LocalOnly)`. This also closes active connections.

- Local scopes exclude external discovery and STUN. `NearbyOnly` requires an
  approved source interface. The application handles radio permissions and
  confirms any network switch before passing a nearby bootstrap hint.
- `NetworkPolicy` sets interface preference and independently controls which
  addresses may be disclosed and which destinations may be contacted.
  The endpoint prefers eligible TCP, then explicitly selected ICE, then UDP
  punching. Authentication failure ends the attempt. No path uses a relay,
  TURN allocation or cloud storage.
- Use one operator profile per endpoint. Persist the highest authenticated
  profile version and keep service pins separate from peer keys. The client
  requires a public WSS service and accepts up to four approved STUN socket
  addresses. A fixed service address still requires TLS name verification.
- For each DNS answer the endpoint uses the kernel's preferred source address
  only if that interface is eligible. An explicit `source` remains binding.
  Up to eight answers share a three-second TCP connection budget. The client
  can try another address before TLS begins. Authentication failures, policy
  denials and protocol errors end the attempt.
- UDP punching tries approved STUN servers of the selected address family
  in order, sharing one socket and a 3.5-second discovery budget. A timeout
  or socket failure allows the next server. A rejected mapping ends the
  attempt. Keep the servers in preference order.
- ICE requires explicit permission to share private host or related addresses
  with a peer. Its dependencies include TURN protocol support. Omit
  `ice-quion` if your build must exclude those dependencies.

## Resource limits

By default, each endpoint allows eight attempts, 32 pending decisions, 32
connections and four concurrent handshakes (two on Android and iOS). Each
connection allows 1 MiB per record, 64 GiB of combined application traffic,
32 million application frames and six hours of use. Configure `Limits` before
binding. Cancelling a partial read or write retires the connection.

## Interruption and recovery

Keep the owner alive for the lifetime of its connections. Observe
`ReceiveLease::stopped` and `Incoming::cancelled` to dismiss stale prompts.
Use `Endpoint::usage` to observe local resource pressure. Report a network
change from the platform callback, then obtain a new lease if receiving.
Revalidate job authority and checkpoint application state before reconnecting.

```no_run
use foctet_endpoint::*;
# async fn recover(owner: &Endpoint, old: &DirectConnection) -> Result<()> {
owner.network_changed().await?;
let mut fresh = owner.reconnect(old, old.peer_id(), ConnectOptions::default()).await?;
assert_ne!(fresh.metadata().exchange, old.metadata().exchange);
// Apply the application's resume and receipt protocol on the new session.
fresh.close().await?;
# Ok(()) }
```

Reconnection requires the same owner, pin, mode and actual path scope.
Supply the private secret again for a send-only private contact. A manual
bootstrap may need a new signed or independently verified hint. Guest cards
cannot be reconnected. Starting a different job requires fresh authorization.
A local close releases ownership and supplies no delivery receipt.
