# Connectivity and asynchronous delivery

Enable the `p2p`, `relay` or `sync` feature on the `foctet` crate to select
the paths your application permits. Direct connections and relayed streams
authenticate the remote endpoint. Offline messages are encrypted for the
recipient devices before upload.

| Boundary | Implementation | Operator visibility |
| --- | --- | --- |
| Direct | Pinned TCP, DNS-SD LAN discovery, signed offers, direct UDP ICE with consent, optional router leases and QUIC, two-peer signaling service | Signaling participants, candidates and time |
| Relay | Mutually authenticated TLS carrier admission and an independently pinned Foctet session between clients | Certificate fingerprints, tenant/circuit, traffic timing and volume |
| Sync | Signed device roster, multi-recipient encrypted record, signed durable receipt, authoritative mailbox CAS | Device membership, writer, recipient set, opaque namespace/collection, sequence, TTL, delivery activity and encrypted size |
| Endpoint | SQLite inbox/outbox and directory checkpoints, causal state and application conflict resolver | The endpoint can recover plaintext and signed historical state for its devices |

## Choosing a path

[Direct connectivity](../foctet-p2p/README.md) uses signed, short-lived
offers. Applications supply the peer pin, invitation and destination policy.
LAN discovery advertises TCP via DNS-SD. The direct ICE profile negotiates one
UDP component, exchanges candidates in a non-trickle offer and hands the
nominated socket to Quinn. A new network requires a fresh exchange. This
profile does not implement TURN or ICE-TCP. An explicit router policy enables
finite IPv4 PCP, NAT-PMP or UPnP IGD leases.

[Relayed streams](../foctet-relay/README.md) require independent carrier
admission and endpoint authentication. The operator can associate both sides
of a circuit and observe traffic volume and timing. Configure tenant ACLs,
circuit quotas and idle deadlines before admitting connections.

[Offline delivery](../foctet-sync/README.md) uses an authority-signed device
directory. Pin the authority and checkpoint the epoch. Writers allocate
sequences durably and upload pending envelopes in order. The gateway assigns
a cursor on first admission. Retrying the same retained envelope returns that
cursor. Recipients verify the issuance roster and current membership and
commit locally before issuing a receipt. The writer retires an outbox entry
after verifying every intended recipient's signed receipt.

Gateway retention begins at first admission. Completion and expiry can remove
the online ciphertext while keeping bounded receipt metadata. A device that
has already decrypted a message can retain it. Backups and database replicas
follow their own retention policies. Use an authoritative backend with atomic
revision checks and protect restored revisions against rollback.

## On-wire sequence

* Signaling clients write their 32-byte public identity, establish a pinned
  Foctet session with the service and receive their observed socket address
  as UTF-8. The next application frame is a signed offer. Each offer starts
  with its 64-byte detached signature followed by the exact signed JSON
  document, bounded at 4096 bytes including the signature. Its fields are
  transport, exchange (namespace and ID), audience, absolute expiry in Unix
  seconds and addresses. ICE offers also carry generation-specific short-term
  credentials and SDP candidate attributes. The pinned signaling service can
  read these credentials. DNS-SD publishes only TCP offers. The peer verifies the exact
  bytes before decoding. An offer is valid for at most 120 seconds. The
  service matches reciprocal roles and exchange IDs. Direct session channel
  bindings distinguish TCP from QUIC and include the namespace and exchange ID.
* Each authenticated relay carrier writes ASCII FRL1 and a 16-byte circuit
  ID. The service associates the externally authenticated carrier with a
  tenant and side. Once a complementary peer joins, each receives one byte
  of value 1. Subsequent bytes carry the endpoint-to-endpoint Foctet
  handshake and application frames. The lexicographically lower Ed25519
  identity initiates. The inner transcript binds the tenant and circuit.
* Native sync RPC clients write their 32-byte public identity and establish a
  pinned session bound to the namespace. Each call sends one FSQ1 request and
  expects one FSP1 response. Only one request is outstanding per connection.
  A timed-out or interrupted client reconnects before retrying the exact
  operation. Workers exchange the same records as HTTP bodies on authenticated
  requests. The edge maps certificate fingerprints to device identities.
* The sync envelope body encodes the header, archive bytes and detached
  signature, in order. Header fields are namespace, epoch, collection, writer,
  sequence, retention and recipients. The receipt body encodes device,
  commitment and signature. IDs are 16 bytes and keys and commitments are 32
  bytes. Signature fields are length-prefixed byte strings of exactly 64
  bytes. Postcard's declaration-order encoding applies. A decoder rejects
  trailing data and unknown magic. See the [record types](../foctet-sync/src/lib.rs)
  and [RPC variants](../foctet-sync/src/rpc.rs). Incompatible wire changes
  require a new discriminator and an explicit reader/migration strategy.
