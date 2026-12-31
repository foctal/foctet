# Test Vectors (Draft v0)

This directory contains deterministic vectors for interoperability and regression checks.

## Stability Policy

- Vector file names are stable during Draft v0.
- Wire-level changes must update both `SPEC.md` and these vectors in the same change.
- Consumers should pin by repository commit for reproducible interop checks.

## Files

- `nan-v1.json` covers hexadecimal plaintext [NAN application records](../docs/nan.md)
  before TLV encoding and encryption. HELLO and READY use `_foctet-nan._tcp`,
  `echo/1` and 262,144 bytes. Every entry in `invalid` must fail structural
  decoding. Channel tests separately enforce sequencing and local expectations.
- `ble-v1.json` covers the provisional [BLE profile](../docs/ble.md). Values are
  hexadecimal. The two encrypted prefaces use the public shared secret and
  salt from `frame-v0.json`, key ID 7, stream 1, flags zero, sequence zero in
  each direction and the application protocol `echo`.
- `frame-v0.json`
  - `shared_secret_hex`: 32-byte hex
  - `session_salt_hex`: 32-byte hex
  - `frame_hex`: encoded byte-stream frame
  - `message_hex`, `datagram_hex`: reliable-message and datagram frames for stream zero, sequence zero, with the same traffic key and plaintext
  - `plaintext_hex`: expected decrypted plaintext as hex
- `handshake-v0.json`
  - `client_private_hex`: 32-byte hex
  - `server_private_hex`: 32-byte hex
  - `client_public_hex`: 32-byte hex
  - `server_public_hex`: 32-byte hex
  - `session_salt_hex`: 32-byte hex
  - `shared_secret_hex`: 32-byte hex
  - `key_c2s_hex`: 32-byte hex
  - `key_s2c_hex`: 32-byte hex
- `archive-v0.json`
  - `recipient_private_hex`: 32-byte hex
  - `payload_hex`: hex
  - `single_archive_hex`: hex
  - `manifest_hex`: hex
  - `parts_hex`: array of hex strings
- `rekey-v0.json` — one deterministic DH-ratchet rekey step (locks the in-session
  rekey key schedule: `derive_ratchet_root` then `dh_ratchet_step`)
  - `session_salt_hex`, `shared_secret_hex`: 32-byte hex (ratchet-root inputs)
  - `ratchet_root_hex`: 32-byte hex (`derive_ratchet_root` output)
  - `rekey_eph_private_hex`, `rekey_eph_public_hex`: 32-byte hex (the rekeying
    side's fresh ephemeral)
  - `peer_ratchet_public_hex`: 32-byte hex (the peer's current ratchet public)
  - `rekey_dh_hex`: 32-byte hex (`X25519(rekey_eph_private, peer_ratchet_public)`)
  - `new_key_id`: integer
  - `new_ratchet_root_hex`, `rekey_key_c2s_hex`, `rekey_key_s2c_hex`: 32-byte hex
    (`dh_ratchet_step` outputs)
- `negative-v0.json` — independently consumed mutation/literal cases for
  unsupported versions/profiles, AEAD and signature corruption, low-order DH,
  malformed control, body/stream truncation, archive corruption, key-id
  exhaustion, and replay-window boundaries

The archive vector is generated with fixed `ArchiveBuildSecrets` so repeated regeneration is byte-for-byte stable across runs.

## Regeneration

```bash
cargo run -p foctet --example gen_vectors
```

The generator intentionally uses deterministic handshake/archive inputs. Do not copy those fixed secrets into production applications.

## Verification

```bash
cargo test -p foctet --test test_vectors
cargo test -p foctet --test test_vector_schema
```

`ciphertext-signature-v1.json` contains the detached signature transcript vector
for `sign_ciphertext`. It is separate from existing envelope wire vectors. The
fixed secret is test-only. The core signature regression asserts these bytes.

`recovery-stream-v1.json` freezes public test-only keys, authenticated 2-of-3
recovery shares, the associated encrypted archive, and a signed streaming file.
Rust consumes these fixtures; `interop/verify_vectors.mjs` independently verifies
signatures, reconstructs every threshold pair, and decrypts the file stream.
Frozen vectors are compatibility evidence. Do not regenerate them during routine
tests; changes to the format require separately reviewed new vectors.

`storage-text-v1.json` freezes canonical signed TEXT records for portable Worker
storage, with public synthetic recipient/writer keys and revisions 1 and 2. Rust
codec tests and the Worker database integration test verify these records.

Crate-local copies of the recovery/stream and signed TEXT vectors allow tests to
run from standalone crate sources. `python3 scripts/check-test-fixtures.py` verifies
that these copies match the canonical files here byte for byte.

## Discovery

[FD01 revision 1](discovery/v1.json) uses the injected clock 1800000000
and public synthetic seeds. The mutation named `private_case.init_plaintext`
addresses the nested expected value. [QUIC extensions](discovery/quic-v1.json)
reuse its keys, profile, namespace, binding and nonces. Select exactly the
carrier's bit for Init. Each case includes independently signed fixed-clock
offers, a synthetic DER leaf from the larger key's side, E and F. The leaf
has a separate key. The addresses are documentation-only. Never dial them.
Check crate-local copies with `python3 scripts/check-test-fixtures.py`.
