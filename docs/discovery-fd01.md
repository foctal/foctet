# Foctet discovery protocol FD01

This is the experimental FD01 interoperability contract. It introduces a separate
discovery grammar and leaves Draft v0 and the P2P signed offer format unchanged.
The portable implementation lives in [foctet-discovery](../foctet-discovery/src/lib.rs).
The [revision 1 vectors](../test-vectors/discovery/v1.json) define the canonical
encodings. [QUIC vectors](../test-vectors/discovery/quic-v1.json) extend coverage.
The namespaces, keys, credentials and addresses in the fixtures are synthetic.
Never contact a fixture address or provision a fixture key.

## Identity and context

All integers are unsigned and big endian. Concatenation is written as `||`.
Quoted labels are ASCII without terminators. H is SHA-256. MAC is full-length
HMAC-SHA256 with constant-time verification. Z is 32 zero bytes. Reject zero
random contributions. A is the requester and B is the receiver. They are
distinct canonical, non-weak Ed25519 public keys of 32 bytes each, distinct
from every service pin. Validate by decoding the point and recompressing it.
The printable ID is exactly 63 characters.

```text
"fep1-" || lowercase_base32_no_padding(key || H("foctet/id/1" || key)[0..4])
```

Reject nonzero trailing bits, case changes, whitespace and alternate spellings.
The checksum detects input mistakes. The application authenticates the pin.
A parsed ID or a manually constructed AuthenticatedPeer is insufficient proof.

P and N are 16-byte operator and application identifiers. P is all-zero only
for local discovery. M is one byte. The locator X depends on M.

| M | X | Authorization |
| --- | --- | --- |
| 1 | Z | Independent mutual pins |
| 2 | `MAC(K, "foctet/private/1" || P || N || B || slot_u64)` | Pair-specific 32-byte secret and pins |
| 3 | `MAC(K, "foctet/guest/1" || P || N || B || expiry_u64)` | Fresh guest keys and 16-byte secret |

```text
slot = floor(unix_seconds / 60)
R = H("foctet/room/1" || P || N || M || B || X)
C = H("foctet/control/1" || R || T || A || B)
```

The guest card is canonical unpadded base64url over exactly 100 bytes,
`"FG01" || P || N || B || issued_u64 || expiry_u64 || K`. Its validity is
positive and at most 300 seconds. Reject issuance over 15 seconds in the
future and expiry at or before now. The receiver reserves a single invitation
and burns it on verified claim before display. Reject competing claimants.
Denial, cancellation, expiry or restart requires fresh guest authority.
Never include the card in a lookup, public address or log.

## Outer records

One record is `"FD01" || kind_u8 || body_length_u16 || body`. Reject extra
bytes, unknown kinds and versions, and records exceeding 5,200 bytes.
Q, L, T and the LAN nonce are separate fresh 16-byte values. All expiry,
time and counter fields below are u64. Signatures are 64 bytes. The service
supplies Q, L and T, except that B supplies T on LAN.

| Kind | Name | Exact body fields in wire order |
| --- | --- | --- |
| 1 | Challenge | R, Q, random[32], time, signature |
| 2 | Login | P, N, M, role_u8, B, X, author[32], challenge_hash[32], signature |
| 3 | Registered | L, expiry |
| 4 | Renew | L, counter |
| 5 | Pending | T, A, B, expiry |
| 6 | Permit | T |
| 7 | Start | T |
| 8 | Flight | T, step_u8, payload |
| 9 | Cancel | T |
| 10 | Unavailable | empty |
| 11 | Released | T |
| 12 | Unregister | L |
| 13 | Delivered | T |
| 20 | LAN Request | R, A, nonce |
| 21 | LAN Reply | nonce, T |

### Remote admission

Use TLS with ordinary WebPKI validation for the installed DNS name. Upgrade
to WSS at `/v1/discovery`, offer only `foctet.discovery.v1`, and send one
`Foctet-Room` header containing 64 lowercase hex characters for R. Require
101 and the exact selected subprotocol. No redirect, ambient proxy, cookies,
browser origin, extension or compression. One binary message carries one
complete record. Send a single frame. Enforce limits on both frame and
reassembled message. Ping and Pong are transport controls only.

Challenge signs the first 88 **body** bytes with context `foctet/challenge/1`.
Login signs the first 162 **body** bytes with `foctet/login/1`.
Use core sign_ciphertext and verify_ciphertext including their existing
domain and length encoding. The challenge hash covers the entire 159-byte
Challenge including the header and signature. Login is 233 bytes. Check the
room, operator, namespace, pin validity and service clock within 15 seconds
before signing. Role 1 requires author B. Role 2 requires author A.
Consume the socket's challenge once even on failure.

1. Upgrade and login each have a five-second ceiling. Register B for 120
   seconds. Renew on the same generation at about 75 seconds with five
   seconds of jitter. Start at counter one and require exact increments.
2. Authenticate A on a second socket. Reserve one pair and issue matching
   Pending to both. B checks eligibility before Permit. The permit window
   is five seconds. Each side must receive Start before sending a flight.
3. The whole exchange has at most 90 seconds from Pending. Check Q/L/T,
   role, phase, live lease and expiry on each transition. Ordinary slots
   have ten seconds. Allow up to 60 seconds for the receiver decision
   and guest sender decision within the same budget. Renewal cannot extend T.
4. Cancel only the matching attempt. Return uniform Unavailable for
   denied, busy or absent receivers. On success enqueue flight six to A
   before Delivered to A and Released to B. These are advisory. A lost
   advisory cannot invalidate a confirmed path. Retire a failed delivery.
   Never replay opaque flights after uncertain delivery.

Use Admission, Registration, Reservation and Flights for the shared checks.
They do not own sockets, durable generations, tombstones or quotas. Retire
a failed transition even if its input could be retried with a different ID.
Bind each role to the admitted socket and reject replacement of a live
registration. Serialize transitions per room and commit each transition
before sending its ordered records. On disconnect or delivery failure, retire
only the matching generation. Never persist sealed flight payloads.

### LAN bootstrap

Use DNS-SD `_foctet-ep._tcp.local.` on allowed interfaces only. Use random
instance and host labels, TTL at most 60 seconds and only TXT `v=1` and
`h=<lowercase hex of first 16 bytes of H("foctet/lan/1" || R || slot_u64)>`.
Check the current and adjacent slots. Withdraw and refresh on rotation.
Android also sends an IPv4 legacy mDNS query from an ephemeral source to
permit a unicast DNS-SD reply. Validate its transaction, source, PTR, SRV,
A and TXT together. No public DNS lookup participates.

A opens on-link TCP to the bootstrap socket and sends kind 20. B checks R
and preliminary eligibility and returns kind 21 echoing the nonce. The same
six flights follow as concatenated records with no WebSocket or extra length
prefix. Read seven header bytes and validate the kind-specific length before
allocating a body. Neither the hint nor the preamble authorizes a connection.

## Peer negotiation

Use ProductionSessionAuth::pinned_identity and ChannelBinding over exactly C
on a fresh Draft v0 session. A initiates control regardless of key order.
Check active state and the proven ID. Use a single claimed MessageEndpoint,
5,163 bytes maximum, stream zero, flags zero and per-direction sequence
0 then 1. No rekey, stream prefix or TLV is used on this control session.

| Step | Sender | Payload | Bytes |
| --- | --- | --- | --- |
| 1 | A | Raw authenticated ClientHello | 199 |
| 2 | B | Raw authenticated ServerHello | 167 |
| 3 | A | Sealed Init | 89 |
| 4 | B | Sealed Pick | 88 |
| 5 | A | Sealed CA | 43–5,163 |
| 6 | B | Sealed CB | 43–5,163 |

Each sealed body includes 38 bytes of frame overhead. Reject legacy hellos,
wrong public authors, duplicates, unsolicited fields and out-of-order slots.

```text
I0   = 01 || nonce_A[16] || capabilities_u16
Init = I0 || MAC(K, "foctet/init/1" || C || I0)
D0   = 02 || nonce_B[16] || carrier_u8
Pick = D0 || MAC(K, "foctet/pick/1" || C || Init || D0)
E    = H("foctet/exchange/1" || C || Init || Pick)[0..16]
CA   = 03 || leaf_len_u16 || leaf || offer_len_u16 || offer
CB   = 04 || leaf_len_u16 || leaf || offer_len_u16 || offer
F    = H("foctet/confirm/1" || C || Init || Pick || CA || CB)
```

The leading numbers above are single hex bytes. In mutual mode replace each
MAC by Z and check it exactly. Require distinct nonzero nonces, nonzero E,
and a nonempty subset of capability bits 0, 1, 2. They correspond to TCP
(1), UDP punching with Quion (2), and ICE with Quion (3). Choose only a
common permitted carrier. Verify the Init proof before exposing Incoming.
For guest mode compare all 16 bytes of
`H("foctet/guest-check/1" || C || Init)[0..16]` independently. B must
approve before Pick and A before CA.

Use the P2P exchange with namespace N and id E. TCP uses empty CA and no
leaves. B advertises a separate bound listener in CB. QUIC requires both
signed offers. The larger raw ID serves QUIC and includes its own DER leaf
of at most 1,024 bytes. The other leaf is empty. The sole trust anchor is
the exact authenticated self-signed leaf. Verify exact DER, SAN
`peer.foctet.invalid`, validity, purpose and handshake signature. Use ALPN
`foctet-punch/1` or `foctet-ice-quic/1`, no active migration and the same
UDP socket used for discovery. The lower ID controls ICE. Preserve consent.

Required offers have 65–4,096 bytes and at most eight addresses. Verify the
exact bytes, author, audience, carrier, N, E, destination and signed expiry.
The existing future horizon is 120 seconds. A failed identity or transcript
check is terminal. Never relax the horizon to compensate for clock skew.
An endpoint may retry the same offer verification once after at most one
second within the existing budget. Never dial before successful verification.
Limit direct establishment to 30 seconds and remaining offer lifetime.

## Final confirmation

Establish an independent pinned Foctet session with the existing carrier
binding and recheck the authenticated peer. Within five seconds exchange
exactly one APPLICATION_DATA TLV on stream zero, flags zero, in each direction.
A sends `"FDC1" || 01 || F` and B replies `"FDC1" || 02 || F`, each exactly
37 bytes. Reject mismatches and duplicates. Application records retain this
single-TLV rule. Apply the plaintext cap plus six TLV bytes and 16 AEAD bytes
to the ciphertext reader before reading. No application data goes to the
discovery service. The six opaque slots can still carry bounded covert data
between modified clients.
