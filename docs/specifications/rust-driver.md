# Rust Driver Specification (`rustegon-driver`, crate `rustegon`)

> Status: **Provisional** (API shape, PD-181), conformance contract **Definitive** (shared with .NET and Java). DEC-014: the Rust driver implements the **Driver Conceptual Model** of [dotnet-driver.md §1](dotnet-driver.md#1-driver-conceptual-model-shared-with-java) and passes the shared conformance suite (`drivers/conformance/`) with results identical to the other drivers (AC-DRV-003). Requirement FR-DRV-005, acceptance AC-DRV-005, tests TC-DRV-RS-NNN.

## 1. Driver Conceptual Model (Rust column)
| Concept | Rust |
|---|---|
| Client (`Send + Sync`, cheap `Clone`, long-lived, owns pool) | `rustegon::Client` (`Client::new(settings)`, `Client::from_connection_string(uri)`) |
| Settings / builder | `Settings` (public fields, `Default`), `Settings::builder()` → `SettingsBuilder::build()`, `Settings::from_connection_string` |
| Database handle | `Database` (`client.database(name)`, `client.default_database()`) |
| Collection handle | `Collection` over `Document` (`db.collection(name)`) |
| Table / time series handle | deferred with their server milestones (PD-069) |
| Session (causal consistency) | `Session` (`client.start_session(causal)`) |
| Transaction | `Transaction` + `client.with_transaction(options, \|tx\| async move { … })` |
| Query builder / RGQL | `Filter`, `Update`, `Sort`, `Projection` builders; `db.query(rgql, params)` |
| Cursor | `Cursor` (`next().await`, `to_list()`, `close()`) |
| Change stream | `ChangeStream` (`next().await`, `resume_token()`, `close()`), `SubscriptionConsumer` (`next().await`, `ack(&batch).await`, `close().await`) |
| Errors | `rustegon::Error` (`Rustegon(Box<RustegonError>)` with an `ErrorClass`, `Argument`, `InvalidState`, `Application`) |
| Codec | module `rustegon::codec` (`Value`, `Document`, `rdoc::encode/decode`, extended JSON, `doc!` macro) |

## 2. Packaging and compatibility
- One crate, package `rustegon-driver`, library name `rustegon` (`use rustegon::Client`). It lives in `drivers/rust/` as a **Cargo workspace of its own** (PD-180): a client crate depends on no server crate (`rustegon-proto`, `rustegon-doc`, … pull the server's internal dependency graph and lints into applications), must be publishable alone and must not inherit the server's `rustegon-sim-api` lint rules. Its `Cargo.lock` started as a copy of the root lock, so dependency versions match the server's and `cargo deny check` with the root `deny.toml` covers it.
- Toolchain: the repository's pinned Rust (`rust-toolchain.toml`, edition 2024, `rust-version` 1.99); supported = the pinned version and later stable releases.
- Dependencies (all already vetted for the server, NFR-CMPL-001): `tokio`, `tonic` (`channel`, `tls-ring`, `tls-native-roots`: rustls with the ring provider only, ADR-024/PD-046; operating-system roots when no CA file is given, PD-065), `prost`/`tonic-prost`, `twox-hash` (RDoc name hashes), `stringprep` (SASLprep, the crate the server uses), `sha2`/`hmac`/`pbkdf2`/`base64`/`subtle`/`zeroize` (SCRAM), `getrandom`, `thiserror`, `tokio-stream`. Build: `protox` + `tonic-prost-build` compile `proto/rustegon/v1/*.proto` in `build.rs` (pure Rust, no `protoc`, as `rustegon-proto`, PD-045); only client stubs are generated, internal module `rustegon::pb` (hidden: the driver's own types are the API).
- The codec modules are a copy of the server's `rustegon-doc` value model, `RDoc` v1 and extended-JSON code (PD-180); `drivers/conformance/codec/*.yaml` pins both to the same bytes. The error table (`src/codes.rs`) mirrors `drivers/conformance/generated/errors.json`; the conformance runner fails when they differ (PD-075).
- Semantic versioning; driver major = protocol major; constant `rustegon::VERSION`. Published on crates.io as `rustegon-driver` (lib `rustegon`); the package carries a copy of `proto/rustegon/v1`, copied into `drivers/rust/proto/` (git-ignored) before `cargo publish` and preferred by `build.rs` (PD-180).

## 3. Connection and configuration
```rust
use rustegon::{Client, Credential, ReadConsistency, Settings, TlsSettings, WriteConcern};
use std::time::Duration;

let client = Client::new(
    Settings::builder()
        .endpoints(["node1.example.com:7700", "node2.example.com:7700"])
        .credential(Credential::scram("app_user", password))   // or Credential::x509() / Credential::api_key(key)
        .tls(TlsSettings { enabled: true, ca_file: Some("/etc/rustegon/ca.crt".into()), ..TlsSettings::default() })
        .default_database("shop")
        .read_consistency(ReadConsistency::Linearizable, None)
        .write_concern(WriteConcern::Majority)
        .connections_per_endpoint(2)
        .connect_timeout(Duration::from_secs(10))
        .operation_timeout(Duration::from_secs(30))
        .retry_reads(true).retry_writes(true)
        .application_name("orders-service")
        .build()?,
)?;
// or: Client::from_connection_string("rustegon://app_user:pwd@node1:7700,node2:7700/shop?appName=orders")?
client.close().await;
```
- `Client::new` performs no network I/O: connections open lazily on the first call, which must run on a Tokio runtime; `client.connect().await` logs in eagerly (credential errors early). Invalid settings fail with `Error::Argument`. Connection string grammar, options and defaults: `drivers/conformance/connstring.yaml` (DEC-014). **ADR-034**: `tls` defaults to `false`; any `tls*` option or `authMechanism=X509` without an explicit `tls` turns TLS on; `tls=false` together with a `tls*` option or `authMechanism=X509` is an error. In `Settings`, `TlsSettings::enabled` is the switch; a CA file, server name or client certificate and `Credential::x509()` imply it the same way (`Settings::tls_enabled`).
- Secrets: passwords and API keys are held in `zeroize::Zeroizing` buffers; `Debug` of `Credential` and `Settings` redacts them; errors never quote them. `Credential::secret()` exposes the secret for callers that need it (never log it).
- **Pool**: `connections_per_endpoint` tonic `Channel`s per endpoint (HTTP/2 multiplexing within each); node selection power-of-two-choices on in-flight calls; a retry avoids the slot that just failed. Several endpoints (retry.yaml R9, DEC-066): a node that cannot be reached is left aside for 5–60 s and its calls go on elsewhere at once; a transaction and a cursor stay on the node that opened them; a write whose answer was lost is retried on its own node only, and fails with its first error when that node is gone. The nodes the cluster announces are used as well unless `discover_topology(false)` (R10, DEC-067). HTTP/2 keepalive 30 s / timeout 10 s; tonic reconnects a failed channel on the next call; messages up to 64 MiB. DNS SRV deferred (PD-069).

## 4. API surface (core)
```rust
use rustegon::{BulkOperation, Filter, Projection, Sort, Update, doc};

let db = client.database("shop");
let orders = db.collection("orders");

orders.insert_one(doc! { "_id" => 42, "status" => "paid", "total" => 120 }).await?;
let one: Option<rustegon::Document> = orders.find_by_id(42).await?;
let docs = orders
    .find(Filter::and([Filter::eq("status", "paid"), Filter::gte("total", 100)]))
    .sort(Sort::desc("createdAt")).limit(50)
    .to_list().await?;
let mut cur = orders.find(Filter::empty()).batch_size(100).cursor().await?;
while let Some(d) = cur.next().await? { /* … */ }
cur.close().await?;

orders.update_one(Filter::id(42), Update::new().set("status", "shipped").inc("version", 1)).if_rev(rev).await?;
let rows = db.query("FROM orders WHERE status = $s", doc! { "s" => "paid" }).await?.to_list().await?;
orders.bulk_write(vec![BulkOperation::Insert(d1), BulkOperation::Delete { id: 7.into(), if_rev: None }]).ordered(false).await?;
```
- Every I/O method returns an `Action` (or, for `find`, a `Find` builder): options are set by chaining, `.await` runs the operation (`IntoFuture`). The option set is shared by all operations, as in the other drivers (an option that does not apply is ignored): `session(&s)`, `timeout(d)`, `if_rev(rev)`, `upsert(bool)`, `ordered(bool)`, `atomic(AtomicMode)` (`Auto` default, `Atomic`, `NonAtomic`), `chunk_size(n)`, `if_exists(bool)`, `if_not_exists(bool)`, `unique(bool)`, `batch_size(n)`, `read_consistency(level, max_staleness)`, `write_concern(wc)`, `validator(v)`. Cancellation is Rust's: dropping the future cancels the call.
- Values are `rustegon::Value`; Rust types convert with `Into<Value>` (`i32`, `i64`, `f64`, `bool`, `&str`, `String`, `Vec<T>`, `Option<T>`, `Document`, `ObjectId`, `Decimal128`); `doc!` builds documents.
- **R1 scope (PD-069)**: as dotnet-driver.md §4 — the operation list is `drivers/conformance/model.yaml`; Rust names follow Rust conventions (`FindByIdAsync` ↔ `find_by_id`, `ListDatabaseNamesAsync` ↔ `list_database_names`). Builders produce the structured AST (`query_ast.proto`) pinned by `drivers/conformance/ast/*.json` (PD-070), never RGQL text. Bulk atomicity: `.atomic(AtomicMode::…)` / `.chunk_size(n)` (transactions.md §6, FR-BLK-001, PD-071: `Auto`, the default, leaves `BulkWriteRequest.atomic` unset = AUTO; the chunk size is sent only when set, server default 1000). Collections are untyped (`Document`); typed mapping (serde) is deferred (PD-182, `drivers/DIVERGENCES.md` §10).
- **Bulk import fast path (FR-BLK-002, PD-328)**: `coll.import_documents(docs) -> Action<'_, ImportResult>` with `docs: impl IntoIterator<Item = Document>` (`IntoIter: Send + 'static`; encoded lazily to RDoc v1 by the driver's codec, batch by batch) over the client-streaming `ImportService.Import` (bulk-import.md §7). Options (shared setters): `target(ImportTarget::Create | ImportTarget::ReplaceEmpty)` (default `Create`, sent without `spec`: a plain collection; indexes and validator come from `ReplaceEmpty` into a collection created beforehand), `generate_ids(bool)` (default `true`; ids are generated by the server, never by the driver), `skip_validation(bool)` (default `false`), `batch_bytes(n)` (RDoc bytes per `ImportBatch`, default 1 MiB = 1048576, valid 1..=4194304, else `Error::Argument` before any I/O; a batch closes before a document that would exceed it, a larger document goes alone). Result `ImportResult { documents: u64, bytes: u64, visible_at: HlcTimestamp { wall_nanos: u64, logical: u32 } }`. Nothing is visible until the end; any error leaves nothing. A document the codec cannot encode fails the call and resets the stream (never ended, so the server never publishes a partial import). Never retried (the input is consumed); refused inside a transaction. The per-call `timeout(d)` (default the client's operation timeout) bounds the whole import: long imports need a longer one. Errors through the usual mapping: RGN-1031 `details["reason"] == "not_empty"`, RGN-1005, RGN-1001, RGN-2009 `reason=cluster_mode`.
- **Counters and revisions** (FR-CNT-001, FR-REV-002, PD-323, data-model.md §10–§11): `coll.counters(id)` returns a `DocumentCounters` handle (no I/O) with `increment(name, delta)`, `get(names)` → `Vec<CounterValue { name, value: Option<i64> }>` (request order; an empty list: every counter in name order; `None` = never incremented) and `delete(name)`, each one `DocumentService.Counters` call (a missing document is RGN-1030); on the collection `list_revisions(id, limit: Option<u32>)` (newest first), `get_revision(id, rev)` → `Option<Document>`, `revert(id, rev)` → `RevertResult { document, inserted }` and `list_deleted_revisions()`. All return `Action`s; a collection of a transaction sends its `txn_id`; reads retry as reads, `increment`/`delete`/`revert` as writes (R7). No `features` gate: an older server answers `UNIMPLEMENTED`.

## 5. Transactions
```rust
use rustegon::{Filter, Isolation, TransactionOptions, Update};

client.with_transaction(
    TransactionOptions::new().isolation(Isolation::Serializable).max_retry_time(Duration::from_secs(120)),
    |tx| async move {
        let acct = tx.collection("bank.accounts");
        acct.update_one(Filter::id("a1"), Update::new().inc("balance", -10)).await?;
        acct.update_one(Filter::id("a2"), Update::new().inc("balance", 10)).await?;
        Ok(())
    },
).await?;

let tx = client.begin_transaction(TransactionOptions::new()).await?;   // manual mode
tx.commit().await?;          // RGN-2006 → tx.resolve().await? reports Committed / Aborted / Unknown
tx.close().await?;           // rolls back if still active; dropping the last handle does it in the background
```
Semantics: [transactions.md §5](transactions.md#5-driver-helper-semantics-normative-for-both-drivers) and `retry.yaml` R6: retryable errors of the callback or the commit roll back (best effort), back off and re-run while `now < start + max_retry_time` (default 2 min); RGN-2006 is resolved with `TransactionService.Status`, never by re-running blindly; a commit failing without `ErrorDetail` after it was sent counts as RGN-2006 (PD-119/PD-122). The callback receives an owned `Transaction` (cheap clone) so its future can be `'static`; it returns `rustegon::Result<T>`, and an application error is returned as `Error::Application` (`Error::application(e)`), rolled back and propagated unchanged (PD-181). Heartbeats run in a Tokio task while the transaction is active. Manual mode exposes the outcome through `Transaction::resolve` (as Go; the .NET/Java exception-attached resolver is the same `Status` call; `drivers/DIVERGENCES.md` §10).

## 6. Sessions and consistency
**Levels and aliases (M10a lane WC; consistency.md §2, §4; PD-767, PD-769).** Besides `ReadConsistency::Linearizable`, `BoundedStaleness` and `Follower`, the read consistency has `Session` (reads at least the session's causality token: read-your-writes, monotonic reads) and `Snapshot` (one consistent snapshot at the session's token, or now without a session). The Cassandra aliases `One`, `LocalOne`, `Quorum`, `LocalQuorum`, `EachQuorum`, `All`, `Serial`, `LocalSerial` are accepted wherever a level is (settings, connection string `readConsistency=`, per operation): `One`/`LocalOne` read like `Follower`, the others like `ReadConsistency::Linearizable`; as the client-wide level, `EachQuorum`/`All` also make write concern `all` the default when none is given. A session keeps the **largest** causality token it saw (a token never goes back). Tested by the driver's unit tests of the mapping; the server side of every level and alias by the server's tests (consistency.md §8).

`let s = client.start_session(true)?` (no I/O) propagates the `rgn-causality-token` trailer of every operation run with `.session(&s)`. Per-operation `read_consistency(level, max_staleness)` (the bound is separate from the level, PD-095), `write_concern(wc)`, `timeout(d)` (one deadline for the operation and all its retries, PD-097).

## 7. Serialization and object mapping
- `rustegon::codec`: value model (`Value::{Null, Bool, Int64, Float64, Decimal, String, Binary, DateTime, Timestamp, ObjectId, Uuid, Array, Object, VectorF32, Counter, MinKey, MaxKey}`), `Document` (ordered, unique names), `rdoc::encode/decode/encode_value/decode_value` byte-exact with RDoc v1 (data-model.md §4, canonical form), `json::to_json/value_to_json(JsonMode::{Canonical, Extended})` and `json::parse_document/parse_value` per data-model.md §2 notes; codec errors are `codec::DocError` with the catalog code (1001–1004, 1040) and convert into `Error::Rustegon` of class `Client`.
- Typed mapping (`serde` derive, `Collection<T>`) is deferred (PD-182).

## 8. Errors and retries
- Every server or transport failure is `Error::Rustegon(Box<RustegonError>)` (`code`, `name`, `class`, `retryable`, `committed: Option<bool>`, `details`, `trace_id`, `retry_after`, `message`). The hierarchy of errors-map.yaml is `ErrorClass` with `is_a`: `err.is(ErrorClass::QuerySyntax)` and `err.is(ErrorClass::Client)` are both true for RGN-1010. Class ids are the language-neutral ids of errors-map.yaml (`ErrorClass::id()`); unknown codes → `ErrorClass::Base`; failures without `ErrorDetail` use the `transport` fallbacks. `PasswordChangeRequired` (PD-076) is raised by the driver after a login whose account must change its password (unless `allow_password_change_only`).
- `Error::Argument` = conformance class `Argument` (invalid settings, builder misuse, before any I/O); `Error::InvalidState` = `InvalidState` (closed client, session, cursor or transaction).
- Retry policy identical to the other drivers (`drivers/conformance/retry.yaml` R1–R8): retried only when `ErrorDetail.retryable` (or the transport fallback) says so, at most `max_retries` (default 1), full-jitter backoff base 10 ms, factor 2, cap 1 s, RateLimited waits at least `retry_after_ms`; reads when `retry_reads`, writes when `retry_writes` with the same `rgn-request-id` (UUIDv7) on every attempt and never inside a transaction; RGQL text is retried as a write; DDL, transaction control, `GetMore`/`KillCursor` never alone; an Execute stream that delivered a batch is not retried; RGN-4005 on a SCRAM/X.509 session re-authenticates once and resends once outside the budget; the operation timeout bounds every attempt and backoff (each attempt sends the remaining time as `grpc-timeout`).

## 9. Observability
Every call carries `rgn-request-id` and the user agent `rustegon-rust/<version>`; logins send `ClientInfo { driver_name: "rustegon-rust", driver_version, application }`. A `tracing` integration, `traceparent` propagation and metrics hooks are deferred (PD-182).

## 10. Change streams
*Provisional (PD-356)*, the same shape in the six drivers (data-model.md §9, `ChangeStreamService`).
- `Collection::watch(WatchOptions)`, `Database::watch`, `Client::watch` (cluster) → `ChangeStream`. `WatchOptions { filter, full_document, full_document_before_change, resume_after, resolved_interval }`; `filter` is RGQL text over the event document. The call returns once the server accepted the stream, so its errors (RGN-1030, 1010, 1001, 1032, 4002) surface there and a later write is delivered; opening is retried like a read; the stream has no deadline. `next()` waits and returns `Ok(None)` when the server ends the stream; resolved checkpoints are not surfaced and only advance `resume_token()`; `close()` (or drop) cancels the call, and a later `next()` is `Error::InvalidState`. **No automatic resume**: after an error, also RGN-3001/3002, open a new stream with `resume_after` = the last `resume_token()`.
- `ChangeEvent { operation, database, collection, id, commit_timestamp, updated_fields, removed_fields, full_document, full_document_before_change, reason, resume_token }`.
- Subscriptions on the client: `create_subscription(name, SubscriptionOptions { database, collection, filter, full_document, full_document_before_change, concurrent_partitions, ack_timeout, batch_max, start_after })` → `SubscriptionInfo` (never retried alone), `delete_subscription(name)` → `bool` (never retried alone), `list_subscriptions()`, `consume(name)` → `SubscriptionConsumer` (never retried alone; RGN-1030 for an unknown name). `next()` → `ChangeBatch { id, events }`, `ack(&batch)`; `close()` ends the request stream and waits at most 5 s for the server to end the call, so the acknowledgements sent before are applied; dropping the consumer detaches at once.
- The calls are not transactional: refused on a transaction handle with `Error::Argument`.

## 11. Testing (TC-DRV-RS-001…035)
| Range | Area |
|---|---|
| TC-DRV-RS-001…010 | Foundation: RDoc codec against `drivers/conformance/codec/*.yaml` (001), SCRAM-SHA-256 + SASLprep vectors (003), error mapping and the catalog table (004), connection strings `connstring.yaml` (005), AST builder vectors (006), TLS and credentials against a TLS node (007), test-server process fixture (008), plain-text default against a plain-text node (009) |
| TC-DRV-RS-011…020 | Client API against the real server: CRUD, cursors, RGQL, bulk, schema, transactions and `with_transaction` (011–015), retry policy on the in-process fake server `retry.yaml` (016, PD-073), conformance runner TC-DRV-CONF-* (020) |
| TC-DRV-RS-021…025 | Object mapping (deferred, PD-182) |
| TC-DRV-RS-026…030 | Robustness: concurrency stress (026), reconnect after a server restart (027); compatibility matrix deferred (PD-119) |
| TC-DRV-RS-031…034 | Bulk import fast path (FR-BLK-002, PD-328): `Create` with a small `batch_bytes` and generated ids (031), `ReplaceEmpty` keeps the unique index and a non-empty target fails with RGN-1031 `not_empty`, unchanged (032), duplicate `_id` → RGN-1005 and no collection (033), `batch_bytes` 0 / 4194305 refused before any I/O (034); batch splitting unit test `collection::tests::import_batches_respect_the_byte_limit` |
| TC-DRV-RS-035 | Change streams and subscriptions (FR-CDC-001, FR-CDC-005, PD-356), beyond the shared cases TC-DRV-CONF-CHANGES-001…007: an event's database, commit timestamp and resume token, the stream's token following it, `watch` refused on a transaction handle, the stored definition of a subscription, the batch id kept by a redelivery, a closed consumer |

All tests are in one integration-test binary, `drivers/rust/tests/conformance/` (shared vectors, fake server, process fixture, runner). Integration tests start `rustegond` from `RUSTEGON_BIN_DIR` (default `<repo>/target/debug`, PD-072): a TLS node from `rustegon init --tls --client-user conf_x509` (certificates used as issued; node role as URI SAN, ADR-035) and a plain-text node with the ADR-034 default; node data directories live under `drivers/rust/target/tmp/rustegon-nodes/` and are removed when the last test using a node ends; without binaries they skip with a message (fail under `CI=true`). The fake server of TC-DRV-RS-016 is generic: it serves every `rustegon.v1` method from the descriptor set, builds replies from protobuf JSON with `prost-reflect` and runs the SCRAM server side. The conformance runner writes `conformance-results.json` (driver `rust`) to `RUSTEGON_CONFORMANCE_RESULTS` (default `drivers/rust/conformance-results.json`); `scripts/ci-local.sh` adds it to the AC-DRV-003 comparison. Local gate: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo nextest run` (plus `cargo test --doc`), `cargo deny check` (root `deny.toml`), all with `--manifest-path drivers/rust/Cargo.toml`.

## 12. Acceptance
AC-DRV-005: the Rust driver passes the conformance suite with results identical to .NET and Java (AC-DRV-003 report), `cargo fmt`/`clippy -D warnings`/`cargo deny` clean, every public item documented (`missing_docs`), no dependency on a server crate.
