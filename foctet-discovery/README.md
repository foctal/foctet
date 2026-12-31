# foctet-discovery

Portable FD01 grammar, service admission, lease and flight checks, locator
derivation and peer proofs. Hosts inject clocks and fresh identifiers. The crate
does not run a resolver, listener, storage engine or scheduler.

Use `Record::decode` for complete records and `body_len` before buffering a TCP
body. Parsing is structural. Use `Admission` once per authenticated service
socket, `Registration` per receiver lease and `Reservation` for the active pair.
Serialize room mutations externally. Expire state before processing each event.
Retire a reservation on an ambiguous send and never persist a flight.

The SDK binds the expected peer through `Room::binding`, a pinned Foctet control
session and a separate direct session. `Candidates` checks framing only. Verify
each signed offer and its destinations with the matching P2P carrier before use.

The repository includes the FD01 specification in `docs/discovery-fd01.md`,
canonical vectors in `test-vectors/discovery` and native client examples in
`foctet-endpoint/README.md`.
