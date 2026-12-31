Foctet Protocol Specification (Draft v0)
========================================

0\. Status
----------

*   **Status**: Draft v0. Wire compatibility is not yet stable. See [SECURITY.md](SECURITY.md) for limitations and [the threat model](docs/THREAT_MODEL.md) for security assumptions.
*   **Spec version**: `foctet-spec/0.4-draft`. The specification is versioned independently of the crate versions: crates may release without spec changes, and this stamp only changes when normative content changes. Any wire-level change MUST bump this stamp and move `test-vectors/` in the same commit (see the compatibility policy below).
*   **Conformance language**: The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be interpreted as in RFC 2119/8174. Unless a section is explicitly marked *informative*, requirements stated with these key words are normative for Draft v0 implementations; an implementation that violates a MUST is not a conforming Foctet implementation even if it interoperates with this codebase.
*   **Scope**: Defines Foctet **Core** (framing, E2EE payload protection, key schedule), **Secure Archive** (encrypted storage format), and references the `application/foctet` one-shot body envelope specification (`docs/http-body-format.md`).
*   **Endpoint discovery**. The independently versioned [FD01 profile](docs/discovery-fd01.md)
    specifies public-key addressing, admission, six control flights and a direct
    transcript confirmation. It uses the unchanged Draft v0 framing and pinned
    handshake. [Discovery fixtures](test-vectors/discovery/v1.json) cover the new profile.
*   Informative wireless mappings. [Wi-Fi Aware](docs/nan.md) and
    [temporary Wi-Fi](docs/wifi.md) carry one application TLV per ordered
    stream frame. [BLE](docs/ble.md) fragments signed hellos and sealed
    reliable messages. All three profiles use application stream 1 with
    flags zero. They preserve Draft v0 framing, key derivation and profile
    IDs. See the [wireless test vectors](test-vectors/README.md).

*   **Deployment guidance**: Recommended production composition patterns are summarized in `docs/recommended-deployments.md`.
*   **Non-goals**: Transport reliability, congestion control, NAT traversal, application semantics. Those are delegated to underlying transports and higher layers.
*   **Compatibility Policy (Draft v0)** — full policy in `docs/POLICIES.md`:
    *   The current release line is `0.x` and may include breaking changes while v0 is still draft.
    *   Any wire-level change MUST update `SPEC.md` and corresponding files under `test-vectors/` in the same change.
    *   There is deliberately **no in-band version/cipher negotiation in v0**; unknown versions/profiles are rejected (no downgrade surface). Negotiation rules for future versions are specified in `docs/POLICIES.md` §1.3.
    *   A stable compatibility commitment is deferred to v1.

* * *

1\. Goals
---------

### 1.1 Primary Goals

*   **E2EE / Zero-Knowledge**: Intermediaries (relays, storage providers) MUST NOT be able to decrypt payloads.
*   **Transport-agnostic**: Works over QUIC, WebTransport, TLS-TCP, WSS, plain TCP, or any byte stream, and over datagram transports via a dedicated datagram API (QUIC, raw-UDP, and browser-WebTransport datagram adapters shipped — see §5.1).
*   **Thin core, strong invariants**: Minimal primitives with strict security guarantees.
*   **Archiveable**: Encrypted data MUST be representable as a file (or multiple files) for offline distribution and later reassembly.

### 1.2 Quality Attributes

*   **Security**: conservative cryptographic defaults, explicit threat model, replay protection, key rotation.
*   **Correctness**: deterministic parsing, explicit validation rules, reproducible test vectors.
*   **Performance**: bounded allocations and streaming-friendly processing.
*   **Extensibility**: versioned wire format, reserved fields, pluggable crypto profiles.

* * *

2\. Terminology
---------------

*   **Endpoint**: A device/user agent that participates in the E2EE session.
*   **Relay**: A forwarding node that routes frames between endpoints. Relays are untrusted.
*   **Frame**: The smallest authenticated and encrypted unit in Foctet Core.
*   **Stream**: An underlying transport stream (e.g., QUIC stream, TCP connection, WebSocket).
*   **Chunk**: A piece of a larger payload (e.g., file) segmented for streaming or storage.
*   **Secure Archive**: File container format for encrypted chunks + metadata needed for reassembly (metadata itself is encrypted except minimal header).

Normative keywords: **MUST**, **SHOULD**, **MAY**.

* * *

3\. Threat Model
----------------

This section is a summary. The **normative, complete threat model** — including
per-threat defenses, residual risks, metadata-leakage inventory, DoS bounds,
key-loss policy, and the WASM boundary — is `docs/THREAT_MODEL.md`.

### 3.1 Adversary Capabilities

*   Can observe, drop, delay, reorder, replay, and inject packets/frames.
*   Can operate relays and storage; relays/storage are considered **honest-but-curious** at minimum, potentially malicious.
*   Cannot break modern cryptography assumptions.

### 3.2 Security Properties Required

*   **Confidentiality**: Payload plaintext not revealed to relays/storage.
*   **Integrity & Authenticity**: Endpoints detect tampering/injection.
*   **Replay protection**: Endpoints detect replayed frames within a session.
*   **Forward secrecy (between sessions)**: A fresh ephemeral X25519 handshake per session means compromise of one session's keys does not reveal other sessions' traffic.
*   **Within-session rekey is a forward-secret DH ratchet.** Each rekey performs a Diffie-Hellman ratchet step (a fresh ephemeral X25519 output mixed into a root-key chain; see §7.1.2), and rekeys alternate between the peers so both ratchet keys rotate. This provides forward secrecy and, across an alternating rekey, post-compromise security. Under strictly one-directional traffic the alternation can stall after one step, so rekey periodically from both ends.
*   **Key separation**: Distinct keys for each direction. Data and control frames share directional keys and sequence allocation; the control flag is authenticated in the header.

### 3.3 Misuse Cases (Implementation Risks)

Implementations MUST document and defend against at least:

*   sequence rollback after crash/restart causing nonce reuse
*   reusing `(key material, key_id, stream_id)` with reset `seq`
*   accepting control messages in invalid session states
*   disabling replay checks in production paths
*   using unbounded allocations from attacker-controlled lengths

Session persistence is not currently specified or supported. An implementation
MUST NOT restore a session, traffic key, or outbound sequence allocator with a
reset or uncertain sequence value under the same traffic key. After a crash or
restart, it MUST establish a fresh session unless a future, versioned
persistence design can atomically preserve every outbound sequence allocator
and its key-generation state across durable storage.

* * *

4\. Architecture Overview
-------------------------

Foctet consists of two related specs:

1.  **Foctet Core** (wire protocol)
    *   Framing
    *   Handshake / session key establishment (or binding to an existing secure channel)
    *   Payload AEAD encryption
    *   Replay/ordering primitives
    *   Rekey mechanism
2.  **Foctet Secure Archive** (storage format)
    *   Container header (minimal plaintext)
    *   Encrypted metadata
    *   Encrypted chunks
    *   Recipient authorization (who can decrypt)
    *   Optional multi-file split and manifest

Relays forward frames without decryption and SHOULD NOT require any Foctet awareness beyond routing.

* * *

5\. Foctet Core
---------------

### 5.1 Transport Requirements

Foctet Core can run over:

*   **Byte stream** transports (TCP, TLS-TCP, WSS, QUIC/WebTransport bidirectional streams): requires Foctet framing delimiter/length prefix.
*   **Datagram** transports (UDP, QUIC datagram, WebTransport datagram): each datagram MUST contain exactly one complete, bounded frame; the maximum datagram size MUST be configured at or below the transport MTU; replay state MUST be committed only after AEAD authentication; and anti-amplification limits MUST be applied at the transport layer. This uses a dedicated datagram API (`foctet_core::datagram::DatagramEndpoint`) that is separate from the byte-stream API and MUST NOT be approximated by reusing the stream API. QUIC (`foctet_transport::quinn::QuinnDatagramChannel`), raw-UDP (`foctet_transport::udp::UdpDatagramTransport`, mandatory anti-amplification for unvalidated server peers), and browser-WebTransport (`foctet_transport::webtrans_browser::BrowserWebTransportDatagrams`, wasm32, over `WebTransport.datagrams`) adapters are implemented. See §5.1.1 for the normative MTU/fragmentation policy.

Transport MUST provide a method to send/receive bytes. Reliability is not required but affects upper-layer behavior.

#### 5.1.1 Datagram MTU, path changes, and fragmentation (normative)

*   **Foctet does not fragment.** A payload whose sealed frame would exceed the configured maximum datagram size MUST be rejected fail-closed (`FrameTooLarge`) before any bytes are sent. Implementations MUST NOT split one application payload across multiple datagrams at the Foctet layer: fragments would be independently lost/reordered, and reassembly state would create a pre-authentication resource-exhaustion surface. Applications that need larger payloads MUST use a byte-stream or message shape instead, or segment **above** Foctet so that every segment is an independent, self-contained payload.
*   **Configured size, not probed size.** The maximum datagram size is configuration (`DatagramConfig::max_datagram_size`, default `DEFAULT_MAX_DATAGRAM_SIZE`), clamped to the transport's reported limit where one exists (QUIC's `max_datagram_size`, WebTransport's `maxDatagramSize`). Foctet performs no path-MTU discovery of its own.
*   **Path changes.** If the underlying path MTU drops below the configured size mid-session (mobility, tunnel changes), transports that enforce their own limit (QUIC, WebTransport) will surface send failures; the raw-UDP adapter cannot detect this, so deployments over raw UDP SHOULD choose a conservative size that survives expected paths (the common guidance is ≤ 1200 bytes of datagram, matching QUIC's pre-validation default) rather than an interface-MTU-derived value. On persistent send failures after a suspected path change, callers SHOULD lower the configured size (new endpoint/config) or re-establish the session; silently truncating or fragmenting is not permitted.
*   **Oversize received datagrams** MUST be rejected without allocation proportional to the claimed length (bounded by `DatagramConfig` limits), as with the stream shape's `max_ciphertext_len`.

### 5.2 Core Concepts

*   Every application message is encoded into one or more **Frames**.
*   Each Frame is encrypted with AEAD and authenticated.
*   Frame headers required for routing/replay are included as **AAD**.

* * *

6\. Frame Format (Wire)
-----------------------

### 6.1 Encoding

*   All integer fields are **unsigned**.
*   Multi-byte integers use **network byte order (big-endian)** unless noted.
*   Variable-length integers MAY be used (e.g., QUIC varint). Draft v0 uses fixed-width for simplicity.

### 6.2 Frame Header (plaintext, authenticated via AAD)

| Field | Size | Description |
| --- | --- | --- |
| magic | 2 | `0xF0 0xC7` |
| version | 1 | Protocol version |
| flags | 1 | Bit flags |
| profile\_id | 1 | Crypto profile identifier |
| key\_id | 1 | Active traffic key identifier |
| stream\_id | 4 | Multiplexing ID (0 if unused) |
| seq | 8 | Monotonic sequence number per (direction, stream\_id) |
| ct\_len | 4 | Ciphertext length (bytes) |

Immediately followed by:

*   `ciphertext[ct_len]` (includes AEAD tag depending on profile)
*   No trailing fields in draft v0

**AAD** MUST include the entire header from `magic` through `ct_len`.
`magic` MUST be present in Draft v0.

### 6.3 Flags (normative)

*   bit0: `HAS_ROUTING` (routing info present at higher layer / relay envelope)
*   bit1: `IS_CONTROL` (control frame vs application data)
*   bit2: `ACK_REQUIRED` (hint for upper layers; no semantics in core v0)
*   bit3: `PADDING` (ciphertext includes padding semantics)
*   others: reserved (MUST be 0; receivers in Draft v0 MUST reject frames with unknown bits)

### 6.4 Sequence Numbers & Replay

*   Sender `seq` MUST be strictly increasing for each `(direction, stream_id, key_id)` tuple.
*   Receiver MUST maintain a replay window per tuple and reject duplicates.
*   Receiver MAY accept out-of-order frames only when they are within the replay window.
    Reliable byte-stream and message adapters reject non-increasing sequences
    within each `(key_id, stream_id)` after authentication. Datagram adapters
    permit reordering within the window. Sequence gaps and cross-stream order
    do not establish application delivery or completeness.
*   Frames outside the window MUST be rejected unless an application profile explicitly defines a different mode.

Default replay window recommendation: 4096 frames.

* * *

7\. Crypto Profiles
-------------------

### 7.1 Frame profiles (v0)

Byte streams use profile `0x01`, reliable messages `0x02`, and datagrams `0x03`.
Each uses X25519, HKDF-SHA256, and XChaCha20-Poly1305. A receiver MUST require
the profile for its transport shape before accepting a frame.

*   Handshake: X25519 ephemeral key agreement
*   KDF: HKDF-SHA256
*   AEAD: XChaCha20-Poly1305
*   Identity: Ed25519 signed transcript or a typed authenticated-channel binding
    is required by production constructors. Unauthenticated operation is a
    dangerous, explicitly feature-gated testing profile.

#### 7.1.1 Nonce Construction

*   XChaCha requires 24-byte nonce.
*   Nonce MUST be unique per key.
*   Draft v0 nonce:
    *   `nonce = key_id(1) || stream_id(4) || seq(8) || domain(1) || zeros(10)` (total 24)
*   The domain byte is the profile ID minus one. Fixed-width integers use big-endian encoding.
*   Endpoints MUST ensure `(key, nonce)` uniqueness; rekey MUST occur before collisions are plausible.

Operational constraints for uniqueness:

*   For a fixed traffic key and shape, `seq` MUST NOT repeat for the same `(direction, stream_id, key_id)` tuple.
*   Reusing a `stream_id` is safe only if `key_id` or traffic key material changes and `seq` restarts from a fresh domain.
*   Reusing the same key material with wrapped `key_id` values is NOT allowed.
*   Implementations SHOULD treat `(direction, stream_id, key_id, seq)` as a write-once space and fail closed on state rollback.

#### 7.1.2 Rekey (DH ratchet)

Endpoints SHOULD rekey on:

*   elapsed time threshold, OR
*   frame-count threshold, OR
*   data-volume threshold

Rekey performs one **Diffie-Hellman ratchet step**. The rekeying side generates a
fresh ephemeral X25519 key pair, computes `dh = X25519(new_ephemeral_private,
peer_current_ratchet_public)`, and advances the root chain and traffic keys via
`HKDF(salt = root, ikm = dh)` (see §7.1.3). It sends the new ratchet public key in
the `Rekey` control message (replacing the former random rekey salt). The
receiver computes the same `dh` with its current ratchet private key against the
new public, advancing identically.

The sender MUST prepare the next root and traffic keys without activating them,
enqueue the exact `Rekey` control frame under `old_key_id`, and activate the
prepared generation only after the transport accepts that frame. If enqueueing
is rejected, the session MUST remain on the old generation. If transmission is
ambiguous after output begins, the transport/session MUST close; the protocol
does not acknowledge rekey delivery or provide ratchet resynchronization.
Only one prepared rekey transaction may exist for a session. A sender may
cancel it and prepare a replacement only when the transport proves that no
control bytes were accepted; otherwise cancellation is forbidden and the
session MUST close. Byte-stream channels flush before explicit rekey commit.
Cancellation while an asynchronous flush is pending MUST retain the exact
prepared control and allow only resumption of that transaction; it MUST NOT
permit new application output or a different rekey.
All fallible outbound rekey allocations, including retained-key storage, MUST
complete during prepare and before control delivery. Commit MUST NOT allocate.
Datagram sessions MUST use a reliable, ordered encrypted control channel; the
control send/receive and datagram-key adoption form one fail-closed operation.

Rekeys **alternate** between the two peers: after a side initiates a rekey it MUST
NOT initiate another until it has received one from the peer (`old_key_id` and the
turn flag enforce this). This prevents the root chain from forking and ensures
both peers' ratchet keys rotate, providing forward secrecy and post-compromise
security across an alternating rekey. These properties require erasure of old
ephemeral and traffic keys; retained generations remain exposed. Recovery after
passive state compromise requires fresh contributions from both peers and an
end to the attacker's endpoint access. The initiator takes the first turn. The
receiver MUST reject a `Rekey` whose `old_key_id` is not its active key, whose
`new_key_id` is not `old_key_id + 1`, or whose transcript binding does not match.

> Status: this ratchet construction is implemented and part of the current Draft
> v0 behavior.

#### 7.1.3 Algorithm Invariants

For all three frame profiles, implementations MUST satisfy all of the following:

*   **X25519 key material**
    *   Ephemeral public/private keys are 32 bytes.
    *   Shared secret output is 32 bytes.
*   **HKDF-SHA256 derivation**
    *   Initial traffic keys use labels `foctet c2s` and `foctet s2c`.
    *   The ratchet root is seeded from the handshake shared secret with
        `HKDF(salt = session_salt, ikm = shared_secret)` and label
        `foctet ratchet init`.
    *   Each rekey advances the ratchet with `HKDF(salt = root, ikm = dh)`: the new
        root uses label `foctet ratchet root`, and the new traffic keys use labels
        `foctet ratchet c2s || key_id` and `foctet ratchet s2c || key_id`.
    *   `key_c2s` and `key_s2c` MUST be derived independently and MUST NOT share output buffers.
*   **AEAD usage**
    *   Cipher is XChaCha20-Poly1305 with 24-byte nonce and 16-byte authentication tag.
    *   AAD MUST be the full plaintext frame header bytes (`magic..ct_len`) exactly as transmitted.
    *   Decryption MUST fail closed on any AEAD authentication error.
*   **Nonce/key domain separation**
    *   Nonce construction MUST follow section 7.1.1 exactly.
    *   For any fixed traffic key, nonce reuse is forbidden.
    *   Implementations MUST rotate key material before any tuple reuse could occur.
*   **Replay-domain consistency**
    *   Replay tracking domain is `(direction, key_id, stream_id, seq)`.
    *   Receivers MUST reject duplicates and frames outside the configured replay window.

* * *

8\. Handshake (Session Establishment)
-------------------------------------

### 8.1 Session Modes

Foctet supports two modes:

1.  **Native Foctet Handshake** (over any transport)
2.  **Bound Mode** (derive traffic keys from an existing secure channel, e.g., TLS exporter)

Draft v0 defines **Native**.

### 8.2 Native Handshake (normative)

*   Each side generates an ephemeral X25519 key pair.
*   Ephemeral public keys are exchanged in control frames (§8.2.1 for the authentication trailer; the exact control-message wire layouts are fixed by `test-vectors/handshake-v0.json` and verified by the independent decoder in `interop/`).
*   Derive shared secret `ss = X25519(eph_priv, peer_eph_pub)`. An all-zero `ss` MUST be rejected. This rule applies to every X25519 use in this specification, including body-envelope and archive recipient wrapping. A sealing API MUST reject a low-order recipient public key; an opening API MUST treat a low-order attacker-supplied ephemeral key as a generic unwrap/authentication failure and MUST NOT disclose recipient matching information.
*   Derive traffic keys:
    *   `prk = HKDF-Extract(salt=session_salt, IKM=ss)`
    *   `key_c2s = HKDF-Expand(prk, info="foctet c2s", L=keylen)`
    *   `key_s2c = HKDF-Expand(prk, info="foctet s2c", L=keylen)`
*   Transcript bindings MUST be verified before any key material is used: `client_transcript_binding = SHA-256("foctet hs client" || client_eph_public || session_salt [|| channel-binding mix])` and `server_transcript_binding = SHA-256("foctet hs server" || client_eph_public || server_eph_public || session_salt [|| channel-binding mix])`, where the optional channel-binding mix is `"foctet channel-binding" || len(binding) as u64-be || binding` and is included only when a non-empty channel binding is configured (both sides MUST agree).
*   Identity binding (Ed25519 transcript signatures, §8.2.1–8.2.2) is REQUIRED by default; running without it demands an explicit opt-in or a typed channel binding (§8.3).

### 8.2.1 Handshake Authentication Payload

Draft v0 native handshake messages MAY carry an authentication payload after the transcript binding:

*   `auth_mode = 0x00` means no handshake authentication is present.
*   `auth_mode = 0x01` means Ed25519 transcript authentication is present and is encoded as:
    *   `identity_public_key[32]`
    *   `signature[64]`

For backwards compatibility with older Draft v0 test vectors, decoders MAY accept handshake messages with no trailing `auth_mode` byte and treat them as unauthenticated.

Every control message begins with `magic = "FCTL"` (4 bytes),
`control_version = 0x00` (1 byte), and `kind` (1 byte). Integers are big-endian.
No trailing bytes are permitted.

| Kind | Value | Body |
| --- | --- | --- |
| ClientHello | `0x01` | `client_eph_public[32] || session_salt[32] || client_transcript_binding[32] || auth` |
| ServerHello | `0x02` | `server_eph_public[32] || server_transcript_binding[32] || auth` |
| Rekey | `0x03` | `old_key_id[1] || new_key_id[1] || ratchet_public[32] || rekey_transcript_binding[32]` |
| Error | `0xff` | `error_code[2]` |

`auth` is either absent (legacy dangerous mode), `0x00`, or
`0x01 || identity_public_key[32] || signature[64]`. The largest encoded control
is therefore 199 bytes. Unknown versions, kinds, authentication modes, lengths,
or trailing data are terminal protocol errors.

### 8.2.2 Transcript Signature Inputs

When `auth_mode = 0x01`, signatures are computed over domain-separated transcript messages:

*   ClientHello authentication input:
    *   `"foctet auth client" || client_eph_public || session_salt || client_transcript_binding`
*   ServerHello authentication input:
    *   `"foctet auth server" || client_eph_public || server_eph_public || session_salt || server_transcript_binding`

The claimed `identity_public_key` MUST verify the corresponding signature.

### 8.2.3 Control-channel and concurrency contract

The initiator sends exactly one ClientHello and accepts exactly one ServerHello.
The responder accepts exactly one ClientHello and sends exactly one ServerHello.
Any other message kind, duplicate, malformed message, EOF, timeout, or
authentication failure before activation terminates the handshake and its
transport. A session becomes active only after transcript, identity or channel
binding, and X25519 checks succeed.

After activation, control messages are Foctet frames with `IS_CONTROL` set.
Rekey controls use the same reliable ordered channel as application frames, or
a dedicated reliable ordered encrypted control channel for datagram data.
Applications must not route controls through an unordered or lossy channel.

Each session has one mutable handshake/ratchet state machine. Concurrent
application streams may allocate distinct `stream_id` values, but outbound
sequence ownership for a given endpoint is exclusive. A `Session` grants at
most one byte-stream channel, one message endpoint, and one datagram endpoint. Implementations must
bound simultaneous handshakes before X25519 or signature work.

### 8.3 Authentication (Recommended)

To prevent MITM:

*   Each endpoint SHOULD have a long-term identity key and present a signature over the transcript.
*   If identity is out-of-band (pre-shared public keys), verification is mandatory.
*   If using a directory / PKI, trust model is defined at higher layer.
*   Implementations targeting production SHOULD support pinned peer identity verification and fail closed when authentication is required but absent.

* * *

9\. Relay Model
---------------

### 9.1 Relay Properties

*   Relay MUST be able to forward frames without decryption.
*   Relay MUST NOT require access to session keys.
*   Relay MAY add an **outer envelope** for routing (not part of Foctet Core).

### 9.2 Outer Envelope (Non-normative, recommended)

To support routing while minimizing metadata:

*   Outer header contains:
    *   destination relay hop id / next hop token
    *   optional connection id
*   Inner Foctet frame remains unchanged and opaque.

Relays MUST NOT alter Foctet frame bytes.

* * *

10\. File Transfer Over Foctet (Streaming)
------------------------------------------

### 10.1 Chunking

*   Large payloads (files) MUST be chunked into fixed-size chunks (e.g., 256 KiB - 4 MiB).
*   Each chunk is carried in one or more frames.
*   Chunk metadata (file id, chunk index, total chunks) MUST be encrypted (inside ciphertext), not in plaintext header.

### 10.2 Reassembly

*   Receiver reassembles chunks based on encrypted metadata.
*   Receiver MUST validate per-chunk integrity via AEAD (already ensured) and optionally an overall file hash (encrypted metadata).

### 10.3 Backpressure & Flow Control

Core has no flow control. Implementations SHOULD:

*   bound in-memory reassembly buffers
*   stream chunks to disk (optional) or to a sink
*   use transport-specific flow control where available (QUIC streams)

* * *

11\. Foctet Secure Archive (Storage Format)
-------------------------------------------

### 11.1 Design Goals

*   Store encrypted content for offline transfer.
*   Support splitting into multiple files.
*   Only authorized recipients can decrypt and reassemble.
*   Storage provider learns minimal metadata.

### 11.2 Container Structure (Single-file)

Plaintext header (minimal):

| Field | Size | Description |
| --- | --- | --- |
| magic | 8 | `"FOCTETAR"` |
| version | 1 | archive version |
| profile\_id | 1 | crypto profile |
| header\_len | 4 | length of encrypted header blob |
| header\_ct | var | encrypted header blob |

Then sequence of encrypted chunks:

| Field | Size | Description |
| --- | --- | --- |
| chunk\_len | 4 | ciphertext length |
| chunk\_ct | var | encrypted chunk record |

Everything beyond the minimal header is encrypted.

### 11.3 Encrypted Header Blob (inside `header_ct`)

Contains:

*   archive\_id (random 128-bit)
*   created\_at (optional)
*   content\_type (optional)
*   file manifest:
    *   file\_id
    *   file\_name (optional)
    *   file\_size
    *   chunk\_size
    *   total\_chunks
    *   overall\_hash (e.g., BLAKE3)
*   recipients list (encrypted **and** individually wrapped keys, see 11.4)
*   optional padding policy

### 11.4 Recipient Authorization (Key Wrapping)

Archive uses a **Data Encryption Key (DEK)**:

*   DEK encrypts header blob and all chunks.
*   For each recipient, DEK is wrapped using recipient's public key:
    *   e.g., X25519-based sealed box / HPKE-like encapsulation (profile-defined)

Only recipients with matching private keys can unwrap DEK and decrypt.

### 11.5 Multi-file Split

Archive MAY be split into:

*   `manifest.far` (contains header\_ct and recipient-wrapped keys)
*   `data.partNNN.far` files containing chunk records

Reassembly rules:

*   manifest provides `archive_id`, `total_parts`, chunk index mapping.
*   parts are order-independent.

### 11.6 Integrity & Tamper Detection

*   Each chunk record MUST include an internal encrypted structure:
    *   chunk\_index
    *   chunk\_plain\_len
    *   chunk\_hash (optional)
    *   payload bytes
*   AEAD authenticates the structure; tampering is detected at decrypt time.
*   Overall file hash in encrypted header allows end-to-end verification after reassembly.

* * *

12\. Security Considerations
----------------------------

### 12.1 Metadata Leakage

Plaintext leakage in v0:

*   Foctet Core: `stream_id`, `seq`, `ct_len`, `key_id`, `profile_id` (and possibly magic/version)
*   Archive: magic/version/profile\_id and encrypted header length

Mitigations:

*   padding (`PADDING` flag) to normalize sizes
*   fixed-size chunks
*   optional cover traffic at higher layer

### 12.2 Replay & Reordering

*   Receivers MUST enforce replay windows.
*   Datagram reordering is permitted within the window. Reliable adapters enforce
    monotonic sequences per key/stream domain as described in §6.4.

### 12.3 Key Management

*   Long-term identity keys MUST be protected by OS keystore when possible.
*   Session keys MUST be kept in memory only and zeroized on teardown.
    Teardown includes dropping shared key handles and prepared rekeys held by
    the application; closing a session cannot erase independently retained copies.
*   Rekey MUST occur per thresholds to reduce blast radius.

Operational guidance:

*   Rekey trigger SHOULD use earliest-of:
    *   `2^20` outbound frames, OR
    *   `1 GiB` outbound plaintext, OR
    *   `10 minutes` elapsed
*   Replay window SHOULD default to `4096` and MAY be increased for high-reordering networks.
*   Until a versioned session-persistence format is specified, implementations
    MUST establish a fresh session after a process restart. They MUST NOT reuse
    a traffic key with reset or uncertain sender sequence state.

### 12.4 Side-channel & Implementation Safety

*   Constant-time crypto primitives.
*   Bounds checks for all lengths.
*   Reject unknown versions/profiles unless explicitly negotiated.
*   Avoid unbounded allocations based on attacker-controlled lengths.

* * *

13\. Performance Considerations
-------------------------------

*   Prefer streaming encrypt/decrypt with bounded buffers.
*   Chunk sizes SHOULD be tuned:
    *   small chunks: better latency, more overhead
    *   large chunks: better throughput, larger memory spikes
*   Implementations SHOULD support:
    *   parallel chunk encryption for archive creation
    *   pipelined frame sending
    *   zero-copy parsing where feasible

* * *

14\. Extensibility
------------------

### 14.1 Versioning

*   `version` changes indicate wire-incompatible changes.
*   A frame profile identifies its cipher suite and nonce domain.
*   Draft v0 reserves plaintext header bits for future extension and requires unknown bits to be zero.
*   Minor additions SHOULD be introduced via:
    *   new profile IDs
    *   encrypted payload TLVs inside ciphertext
    *   optional outer-envelope metadata (out-of-core)

Compatibility policy targets:

*   Draft v0 (`0.x` line): breaking changes are allowed, but MUST update spec and vectors together.
*   v1+: wire compatibility MUST be preserved within major version, and incompatibilities MUST use a new wire `version`.

Draft v0 fixes the frame profile by transport shape (§7.1). There is no
in-band negotiation or fallback. Upgrade both endpoints before exchanging
messages or datagrams with the shape-specific profiles.

A future negotiated version must define authenticated ordered offer and
selection fields inside the signed/channel-bound handshake transcript. The
selection must be a member of the initiator's offer and both offer and selection
must feed traffic-key derivation. Until such a wire version is specified,
migration uses a separately configured endpoint or authenticated outer
protocol identifier (for example an ALPN value); automatic probing and fallback
on the same security context are forbidden.

### 14.2 Encrypted Payload TLV (Recommended)

Inside ciphertext, define a simple TLV:

*   type (u16, big-endian)
*   length (u32, big-endian)
*   value

This allows future features (ack hints, compression hints, file metadata) without changing plaintext header.

The reference implementation bounds one decoded sequence to 4,096 records and
16 MiB + 6 encoded bytes (one maximum-sized value plus its header). These are
resource limits, not new wire fields. Empty and unknown records count toward the
record limit. The decoder validates the entire sequence before allocating values;
the encoder applies the same limits. Profiles that need larger payloads should
split them into bounded frames instead of increasing these limits implicitly.

### 14.3 Unknown-Type Handling Policy

Draft v0 behavior:

*   Unknown plaintext header flag bits: MUST reject.
*   Unknown control message kinds: MUST reject.
*   Unknown TLV types inside ciphertext: MAY be ignored only when the application profile explicitly allows it.

v1 target behavior:

*   Unknown critical extensions MUST fail closed.
*   Unknown non-critical extensions SHOULD be safely ignored.
*   Criticality signaling SHOULD be explicit (for example, a flag bit or type range convention).

### 14.4 Extension Guidelines

Future extension designs SHOULD:

*   avoid adding unauthenticated plaintext fields
*   preserve replay-domain semantics
*   define deterministic parse-failure behavior
*   include test vectors before enabling by default

* * *

15\. Test Vectors, Validation, and Error Conditions
---------------------------------------------------

### 15.1 Draft v0 vectors

The repository includes deterministic vectors under `test-vectors/`:

*   `frame-v0.json`
*   `handshake-v0.json` (includes authenticated ClientHello / ServerHello control encodings)
*   `archive-v0.json`

Implementations SHOULD validate these vectors as part of CI.

### 15.2 Vector validation expectations

Implementations SHOULD validate both:

*   value-level behavior (decrypt/derive outputs match expected values), and
*   schema-level behavior (required fields exist and have valid hex encoding/lengths).

### 15.3 Mandatory parse/decrypt rejection cases

Core implementations MUST reject at least the following:

*   invalid frame header length
*   invalid magic/version/profile
*   unknown or reserved plaintext header flag bits in Draft v0
*   ciphertext length mismatch (`ct_len` mismatch)
*   AEAD authentication failure
*   replayed frames and frames outside replay window
*   malformed TLV/control payloads

Archive implementations MUST reject at least the following:

*   invalid magic/version/profile
*   malformed/truncated container bytes
*   missing recipient wrapper
*   hash mismatch on plaintext/chunks/parts
*   missing or duplicated split-part indices
*   AEAD authentication failure

* * *

Appendix A: Recommended Defaults (Draft)
========================================

*   chunk\_size: 1 MiB
*   replay\_window: 4096
*   rekey\_threshold:
    *   2^20 frames OR 1 GiB OR 10 minutes (whichever comes first)
*   profile: 0x01
*   replay acceptance mode: strict (duplicates and out-of-window frames rejected)
*   control message handling: fail closed on unknown kind

* * *

Appendix B: Minimal State Machines (Sketch)
===========================================

Sender (per stream\_id)
-----------------------

*   INIT -> (handshake complete) -> ACTIVE
*   ACTIVE: seq++, encrypt, send
*   ACTIVE -> REKEY -> ACTIVE
*   ACTIVE -> CLOSED

Receiver (per stream\_id)
-------------------------

*   INIT -> ACTIVE
*   ACTIVE: verify AAD/tag, replay check, deliver
*   ACTIVE -> REKEY -> ACTIVE
*   ACTIVE -> CLOSED

## Detached ciphertext signatures

Existing body, stream, and archive wire encodings are unchanged. Detached writer
signatures are carried separately by the application. This construction is
ordinary Ed25519 over the following 32-byte SHA-256 digest, not Ed25519ph:

```
SHA256(
  ASCII("foctet ciphertext signature v1") || 0x00 ||
  uint64_be(context_length) || context ||
  uint64_be(ciphertext_length) || ciphertext
)
```

The signature is exactly 64 bytes. Verification MUST use strict Ed25519
verification with an independently trusted writer public key and MUST precede
decryption. The application context MUST distinguish the protocol purpose and
unambiguously encode its expected tenant, object, and version as applicable.
A key delivered with the object MUST NOT establish trust by itself. Signatures
do not replace HTTP replay prevention, authorization, or rollback checkpoints.
For split archives, sign the manifest bytes, whose authenticated hashes cover
the parts. Signed storage helpers use the existing storage-record AAD as context.

## Authenticated recovery shares (FOCTETSS v1)

This optional `foctet-archive/threshold` format uses vsss-rs GF(256) Shamir
sharing (AES polynomial 0x11b) for a randomly generated 32-byte X25519 recipient
secret. It is distinct from file splitting. The archive remains the existing
single-file format and has that recipient as its sole recipient.

Each share is exactly 187 bytes, in order:

| Field | Bytes |
| --- | ---: |
| ASCII `FOCTETSS` | 8 |
| Random recovery-set ID | 16 |
| Threshold k, total n | 1 each |
| X25519 recipient public key | 32 |
| BLAKE3 of exact archive bytes | 32 |
| Nonzero GF(256) share index | 1 |
| Secret share value | 32 |
| Detached writer signature | 64 |

The signature authenticates the first 123 bytes with the detached-ciphertext
signature transcript and context `foctet recovery share v1`. Require
`2 <= k <= n <= 255`. Authenticate every supplied share against an independently
pinned writer and trusted descriptor; reject duplicates, mixed sets, corruption,
wrong archive hashes, and fewer than k or more than n shares. After interpolation,
verify the recovered public key before opening the archive. No subset search is
performed when a supplied share fails authentication.

Shares are secret material; store and transmit them encrypted under independent
custodian keys. A public descriptor is not a rollback checkpoint unless obtained
from a trusted source. Rotation creates a fresh archive and set; old shares cannot
be revoked from holders of an old threshold. This new composition still requires
independent cryptographic review before a production assurance claim.

## Signed streaming files (FOCTETFS v1)

This bounded-memory format is separate from existing single/split archives. Its
prefix is ASCII `FOCTETFS` followed by version byte 1. Every subsequent record is
`length: u32_be || bytes[length] || signature[64]`. Readers enforce limits before
allocating records. The first record is an existing FOCTETHS stream header. Later
records are existing stream chunk frames, with sequential indices and authenticated
FINAL. A successful reader requires FINAL and immediate EOF; trailing bytes,
truncation, reordering, or signature failure invalidate the entire output.

Let `C = "foctet signed file stream v1\0" || application_context`, where the
application context is at most 60 KiB and is independently supplied by the reader.
The first record's detached signature uses context C. Every chunk record's
signature uses `C || BLAKE3(header)`. Core stream AEAD uses context C for all
chunks. Thus each signature binds the writer, purpose, exact header, and index.
The library writer emits an empty FINAL after all data; the reader also accepts
valid core FINAL frames containing data. Default budgets are 1 MiB per plaintext
chunk, 1 TiB total plaintext, and 2^24 frames including FINAL. Applications should
reduce these budgets to their requirements and impose I/O deadlines externally.

Decryption to an arbitrary writer is provisional until success. File extraction
uses a restricted temporary file in the destination directory, validates the full
stream, syncs the file, and publishes without overwriting an existing destination.
Directory durability and filesystem semantics remain platform-dependent. The
format supports one recipient; multi-recipient small files use existing archives.

## HTTP writer signatures

Complete protected-context requests and responses can carry the detached writer
signature in `x-foctet-writer-signature` as exactly 128 lowercase hexadecimal ASCII
characters. Duplicate headers are rejected. Its transcript signs exact body bytes
with the canonical protected HTTP AAD as context. Receivers must explicitly require
a trusted writer pin; stripping the header then fails. Unprotected/raw methods
reject a configured writer policy. The signature does not replace request replay
checks, response correlation, or application authorization.

For direct signed chunk APIs, the signature context is
`"foctet signed stream chunk v1\0" || u64_be(header.length) || header || context`.
A signature is a separate sidecar for each existing chunk frame. Byte-reader APIs
do not implicitly parse this sidecar; callers must use `open_signed_chunk` and
require a writer, or authenticate the surrounding transport/application explicitly.


## Signed storage TEXT v1

Worker-compatible storage may transport the existing signed storage envelope as
ASCII `FCT1.<ciphertext-base64>.<signature-base64>`. Both fields use RFC 4648
standard Base64 with canonical padding and zero unused bits. Whitespace, alternate
alphabets, omitted padding, additional fields, an empty ciphertext, and signatures
other than 64 decoded bytes are rejected. The complete text is limited to
1,048,576 bytes by the portable adapter. No trust is established by parsing it.

The signature and storage-record AAD are unchanged from the signed storage API.
The reader supplies the trusted namespace, record identity, expected revision and
writer public key separately. Portable SQL revisions are positive signed BIGINTs.
A database row version alone is not an authenticated freshness checkpoint. The
format contains neither plaintext keys nor a self-authorizing writer pin. There
is no automatic fallback to unsigned v0.5 storage envelopes.


## Optional connectivity and delivery protocols

The direct offer exchange, transient relay circuit handshake and encrypted sync
records have independent version and trust boundaries. Their wire sequences,
scope bindings, delivery rules and compatibility constraints are specified in
[connectivity and asynchronous delivery](docs/ecosystem.md#on-wire-sequence).
