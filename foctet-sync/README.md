# foctet-sync

Deliver signed, encrypted records to offline devices and verify completion
using recipient-signed durable receipts. The default client supplies portable
wire, directory, encryption and causal-state types. The sender and gateway
can run in different trust domains.

| Feature | Capability |
| --- | --- |
| gateway | Bounded mailbox transitions, backend contract and volatile memory backend |
| network | Pinned native Foctet RPC client and bounded retry |
| journal | SQLite durable endpoint inbox, outbox and trusted directory checkpoints |
| sql | SQLite, PostgreSQL, MySQL and MariaDB gateway backends |
| worker-storage | D1 and remote libSQL/Turso over Worker storage drivers |
| server | Native gateway binary with SQL and network support |

The default crate requires Rust 1.88. The SQLx-backed `journal`, `sql` and
`server` features require Rust 1.94. Use `SqlBackend::open_sqlite` when a local
database filename comes from the filesystem.

## Send and recover

Provision an independent namespace-authority pin and a minimum trusted epoch.
Each authorized device supplies an Ed25519 identity and a separate X25519
encryption public key. The authority verifies the enrollment out of band and
issues a signed `TrustedDirectory`. The [offline example](examples/offline.rs)
creates a directory, commits a group message to an outbox, admits it to a SQL
gateway, receives it at two devices and verifies the receipts.

```sh
cargo run -p foctet-sync --features journal,sql --example offline
cargo run -p foctet-sync --features journal,sql --example retention
cargo run -p foctet-sync --features journal,gateway,network --example path_recovery
```

Use `Journal::compose` for atomic sequence allocation. Publish each writer's
pending cloud deliveries in increasing sequence order. Gaps can represent
completed direct-only deliveries. An explicitly abandoned or superseded
outbox entry can be removed with `Journal::cancel`. This action produces no
receipt and concerns local retries only. Retry ambiguous outcomes with the original signed bytes.
`Journal::accept` verifies, decrypts, durably records the ciphertext and then
signs the receipt. Keep the device key and its issuance roster available to
read that ciphertext later. Applications providing their own commit hook must
make it durable and idempotent before returning success. `Journal::finish`
checks the frozen recipient set. An application applying external side effects
must maintain its own transactional idempotency boundary.

| Retention | Payload deletion |
| --- | --- |
| Persistent | Explicit authorized deletion |
| TimeToLive | TTL since first admission |
| UntilDelivered | Every required device has signed a receipt |
| UntilDeliveredOrExpired | First of expiry or complete delivery |

Use `RetentionRules::resolve` for namespace defaults, collection overrides,
per-envelope choices and application limits. The gateway independently enforces
its operator limits. A replay cannot extend an existing deadline. The payload
and its retention are immutable. Changing policy for future messages requires
a newly signed envelope. Deletion removes the live payload. SQLite pages, WALs,
database replicas, provider history, backups and recipient devices have distinct
retention schedules. Set backup expiration and disk encryption independently.

The local journal caps the main database at 65,536 pages by default (256 MiB
with 4 KiB pages). Set the quota at open time with `open_with_page_limit`.
Budget additional filesystem space for the WAL and shared-memory files.
Checkpoint the current authority-signed roster on every recipient journal.
Historical envelope admission checks current writer and recipient bindings in
the same transaction as the inbox commit. Custom durable receivers should call
`Envelope::authorize_delivery` using the historical and latest trusted rosters
before accepting a historical publication. A stale or withheld membership
update limits how quickly a client can enforce revocation.

Quota failures leave the entry pending and produce no completion receipt.

## Self-hosted gateway

Build with `cargo build -p foctet-sync --features server --bin foctet-syncd`.
Use a private 32-byte raw gateway identity seed. Provision its independent
Ed25519 pin on clients. Serialize the authority-issued roster with
`TrustedDirectory::to_bytes`. One instance serves one namespace. The namespace
and authority arguments are contiguous hex (16 and 32 bytes respectively).
Supply database credentials via the process secret environment. SQLite example:

```sh
FOCTET_SYNC_DATABASE_URL='sqlite://mailbox.db?mode=rwc' foctet-syncd 127.0.0.1:7442 gateway.seed "$NAMESPACE" "$AUTHORITY" roster.bin ttl-only
```

To issue a roster offline, write the verified device Ed25519 and X25519 public
keys as two hex fields per line in `devices.txt`. Keep the authority seed off
the gateway. Advance the epoch by one for each membership transition.

```sh
cargo run -p foctet-sync --features enrollment --example issue_directory -- authority.seed "$NAMESPACE" 1 devices.txt > roster.bin
```

Use `ttl-only` to require a bounded lifetime or `allow-unbounded` to explicitly
enable persistent and until-delivered modes. The default cap is 30 days for
finite TTLs, 256 records including completion metadata and 512 KiB serialized
state per namespace. Completion evidence remains for 24 hours after payload
deletion. Reconcile sender outboxes within that window. Late senders may need
out-of-band receipts or a new authenticated snapshot. Clock accuracy affects
TTL processing. The native daemon sweeps every 30 seconds.

Connect to an authoritative writable primary with durable commits. For remote
SQL use verified TLS with the expected server identity. The MySQL-compatible
schema requires InnoDB. Keep PostgreSQL fsync and synchronous commits enabled,
and configure InnoDB to flush its log on commit. Manage backup/restore so a
live namespace cannot silently restart from a stale revision.

## Worker gateway

The [Worker](examples/worker/src/lib.rs) handles binary POST requests at
`/v1/sync`. Configure Cloudflare mTLS for the route. Set `NAMESPACE`,
`AUTHORITY`, `SIGNED_ROSTER` (hex-encoded signed directory), `RETENTION` and
`CERTIFICATE_ACL` (JSON mapping lowercase SHA-256 leaf certificate hex to
Ed25519 identity hex). It accepts certificate verification results from the
edge's connection metadata. Set `BACKEND=d1` with a D1 binding named `DB`, or
`BACKEND=libsql` with `LIBSQL_URL` and the secret `LIBSQL_TOKEN`. Configure
an edge request rate limit and a cron trigger for expiration cleanup.

A [Wrangler configuration](examples/worker/wrangler.toml.example) lists the required bindings and schedule. The [custom backend example](examples/custom_backend.rs) demonstrates atomic revision checks across gateway handles.

See [connectivity and asynchronous delivery](../docs/ecosystem.md) for the
wire sequence and the metadata visible to each service.
