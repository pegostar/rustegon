# Go Driver Specification (`github.com/pegostar/rustegon/drivers/go`)

> Status: **Provisional** (API shape, PD-190), conformance contract **Definitive** (shared with .NET and Java). DEC-014: the Go driver implements the **Driver Conceptual Model** of [dotnet-driver.md §1](dotnet-driver.md#1-driver-conceptual-model-shared-with-java) and passes the shared conformance suite (`drivers/conformance/`) with results identical to the .NET and Java drivers (AC-DRV-003).

## 1. Driver Conceptual Model (Go column)
| Concept | Go |
|---|---|
| Client (goroutine-safe, long-lived, owns pool) | `*rustegon.Client` (`rustegon.New(opts ...Option)`) |
| Settings / builder | `rustegon.Settings`, functional `Option`s (`WithEndpoints`, `WithCredential`, …), `ParseConnectionString` |
| Database handle | `*rustegon.Database` (`client.Database(name)`) |
| Collection handle | `*rustegon.Collection` over `rdoc.Document` (`db.Collection(name)`) |
| Table / time series handle | deferred with their server milestones (PD-069) |
| Session (causal consistency) | `*rustegon.Session` (`client.StartSession(...)`) |
| Transaction | `*rustegon.Transaction` + `client.WithTransaction(ctx, fn, ...)` |
| Query builder / RGQL | filter/update/sort/projection builders (`rustegon.Eq`, `rustegon.Set`, `rustegon.Asc`, `rustegon.Include`); `db.Query(ctx, rgql, params)` |
| Cursor | `*rustegon.Cursor` (`Next`/`Document`/`Err`/`Close`, plus `All` as `iter.Seq2`) |
| Change stream | `*rustegon.ChangeStream` (`Watch` on collection, database, client); subscriptions: `*rustegon.SubscriptionConsumer` (§10) |
| Errors | `*rustegon.Error` with an `ErrorClass` (errors-map.yaml class ids), matched with `errors.As` / `errors.Is` |
| Codec | package `rdoc` (`rdoc.Document`, `EncodeDocument`, `DecodeDocument`, extended JSON) |

## 2. Packaging and compatibility
- One Go module, `github.com/pegostar/rustegon/drivers/go` (path inside the public repository `github.com/pegostar/rustegon`; released by the tag `drivers/go/vX.Y.Z`, the subdirectory tag form Go requires; a vanity path stays possible later, PD-190). Packages: `rustegon` (client API, module root), `rdoc` (RDoc v1 codec, extended JSON, value model), `internal/pb/rustegon/v1` (generated gRPC stubs, internal: the driver's own types are the API, as in .NET and Java), `internal/scram` (SCRAM-SHA-256 + SASLprep), `internal/testserver` (process fixture, PD-072).
- Toolchain: the `go` directive of `go.mod` (Go 1.27); supported = the two latest Go releases, as the Go project itself supports.
- Dependencies: `google.golang.org/grpc`, `google.golang.org/protobuf`, `github.com/zeebo/xxh3` (RDoc name hashes), `golang.org/x/text` (NFKC for SASLprep), `gopkg.in/yaml.v3` (the exported conformance-vector checkers `rdoc.CheckVectors` / `scram.CheckVectors`; not used on the request path). No cgo.
- Generated code is checked in: `scripts/generate.sh` regenerates the stubs from `proto/` with `buf generate` (pinned `buf`, `protoc-gen-go` matching the protobuf module version, `protoc-gen-go-grpc`) and `errorcodes_gen.go` from `drivers/conformance/generated/errors.json` (PD-075). Semantic versioning; driver major = protocol major; constant `rustegon.Version`.

## 3. Connection and configuration
```go
client, err := rustegon.New(
    rustegon.WithEndpoints("node1.example.com:7700", "node2.example.com:7700"),
    rustegon.WithCredential(rustegon.ScramCredential("app_user", password)), // or X509Credential() / APIKeyCredential(key)
    rustegon.WithTLS(rustegon.TLSSettings{Enabled: true, CAFile: "/etc/rustegon/ca.crt"}),
    rustegon.WithDefaultDatabase("shop"),
    rustegon.WithReadConsistency(rustegon.Linearizable, 0),
    rustegon.WithWriteConcern(rustegon.Majority),
    rustegon.WithConnectionsPerEndpoint(2),
    rustegon.WithConnectTimeout(10*time.Second),
    rustegon.WithOperationTimeout(30*time.Second),
    rustegon.WithRetryReads(true), rustegon.WithRetryWrites(true),
    rustegon.WithApplicationName("orders-service"),
)
// or: rustegon.New(rustegon.WithConnectionString("rustegon://app_user:pwd@node1:7700,node2:7700/shop?appName=orders"))
defer client.Close(ctx)
```
- `New` performs no network I/O (channels connect lazily); invalid settings fail with an error matching `rustegon.ErrArgument`. Connection string grammar, options and defaults: `drivers/conformance/connstring.yaml` (DEC-014). **ADR-034**: `tls` defaults to `false`; any `tls*` option or `authMechanism=X509` without an explicit `tls` turns TLS on; `tls=false` together with a `tls*` option or `authMechanism=X509` is an error. In `Settings`, `TLS.Enabled` is the switch; `WithTLS` with a CA file, server name or client certificate and `X509Credential` imply it the same way.
- Secrets (`Credential`, passwords and API keys of a connection string) are never logged; `Credential.String()` and `Settings.String()` redact them; errors never quote them.
- **Pool**: `ConnectionsPerEndpoint` `*grpc.ClientConn` per endpoint (HTTP/2 multiplexing within each); node selection power-of-two-choices on in-flight calls; a retry avoids the connection that just failed. Several endpoints (retry.yaml R9, DEC-066): a node that cannot be reached is left aside for 5–60 s and its calls go on elsewhere at once, a login included; a transaction and a cursor stay on the node that opened them; a write whose answer was lost is retried on its own node only, and fails with its first error when that node is gone. "Cannot be reached" is an `Unavailable` of a call that never got an HTTP/2 stream (`grpc.Peer` left empty), not a text in the error; everything else counts as sent. The nodes the cluster announces are used as well unless `WithDiscoverTopology(false)` (R10, DEC-067); one that is no longer announced keeps its connections for the transactions and cursors it holds, until the client closes. Keepalive 30 s / timeout 10 s; reconnect with gRPC exponential backoff capped at 5 s (as .NET PD-119); messages up to 64 MiB. DNS SRV deferred (PD-069).

## 4. API surface (core)
```go
db := client.Database("shop")
orders := db.Collection("orders")

res, err := orders.InsertOne(ctx, rdoc.Document{{Name: "_id", Value: 42}, {Name: "status", Value: "paid"}})
doc, found, err := orders.FindByID(ctx, 42)
docs, err := orders.Find(rustegon.And(rustegon.Eq("status", "paid"), rustegon.Gte("total", 100))).
    Sort(rustegon.Desc("createdAt")).Limit(50).All(ctx)
cur, err := orders.Find(rustegon.EmptyFilter()).BatchSize(100).Cursor(ctx)
for cur.Next(ctx) { use(cur.Document()) }
err = cur.Err(); cur.Close(ctx)

u, err := orders.UpdateOne(ctx, rustegon.ID(42), rustegon.Set("status", "shipped").Inc("version", 1), rustegon.IfRev(rev))
rows, err := db.Query(ctx, "FROM orders WHERE status = $s", rdoc.Document{{Name: "s", Value: "paid"}})
bulk, err := orders.BulkWrite(ctx, []rustegon.BulkOperation{rustegon.BulkInsert(d1), rustegon.BulkDelete(7, "")}, rustegon.Unordered())
```
- Every I/O method takes a `context.Context` first (cancellation and deadline; the context's deadline and the operation timeout both bound the operation, PD-097). There is no separate async API: goroutines are the concurrency model.
- Per-operation options are variadic `rustegon.OpOption` values shared by all operations (`InSession(s)`, `Timeout(d)`, `IfRev(rev)`, `Upsert()`, `Unordered()`, `Atomic(mode)` (`AtomicModeAuto` = zero value, `AtomicModeAtomic`, `AtomicModeNonAtomic`), `ChunkSize(n)`, `IfExists()`, `IfNotExists()`, `Unique()`, `BatchSize(n)`, `ReadConsistencyOf(level, maxStaleness)`, `WriteConcernOf(wc)`, `WithValidator(v)`, `Isolation(level)`, `ReadOnly()`, `Label(s)` (of a transaction, at most 128 bytes, FR-TXN-010), `MaxRetryTime(d)`); an option that does not apply to an operation is ignored.
- Values passed to builders and documents are `rdoc` values; Go convenience types (`int`, `float32`, `time.Time`, `[]byte`, `map[string]any`, slices) are normalized by `rdoc.Normalize`.
- **R1 scope (PD-069)**: as dotnet-driver.md §4 — the operation list is `drivers/conformance/model.yaml`; the Go member names follow Go conventions (`FindByIdAsync` ↔ `FindByID`, `ListDatabaseNamesAsync` ↔ `ListDatabaseNames`). Builders produce the structured AST (`query_ast.proto`) pinned by `drivers/conformance/ast/*.json` (PD-070), never RGQL text. Bulk atomicity: `Atomic(mode)` / `ChunkSize(n)` (transactions.md §6, FR-BLK-001, PD-071: `Auto`, the default, leaves `BulkWriteRequest.atomic` unset = AUTO; the chunk size is sent only when set, server default 1000). Collections are untyped (`rdoc.Document`); typed object mapping (struct tags) is deferred (PD-190, `drivers/DIVERGENCES.md`).
- **Bulk import fast path (FR-BLK-002, PD-328)**: `coll.ImportDocuments(ctx context.Context, docs iter.Seq[rdoc.Document], opts ...OpOption) (rustegon.ImportResult, error)` streams `docs` (e.g. `slices.Values(list)`) to `ImportService.Import`: one `ImportHeader`, then `ImportBatch` messages of RDoc v1 encoded like an insert. Options: `Target(t)` (`ImportCreate`, the zero value, no `spec`: a plain collection; `ImportReplaceEmpty`: an existing empty collection, its options/indexes/validator kept), `GenerateIDs(on)` (default `true`: the server gives an objectId `_id`, none is generated client-side), `SkipValidation()`, `BatchBytes(n)` (RDoc bytes per message, default 1 MiB, valid 1…4194304, otherwise an `ErrArgument` error before any RPC; a batch is closed before a document that would exceed it, a larger document goes alone). Result `ImportResult{Documents, Bytes uint64; VisibleAt HLCTimestamp{WallNanos uint64; Logical uint32}}`. Nothing is visible until the end; any error leaves nothing. Never retried (the input is consumed and a failed import leaves nothing); errors (RGN-1031 `Details["reason"]`, RGN-1005, RGN-1001, RGN-2009) arrive as `*rustegon.Error`. The operation timeout bounds the whole import like any call: long imports need a longer `Timeout(d)`. Not allowed inside a transaction (`ErrArgument`).
- **Counters and revisions** (FR-CNT-001, FR-REV-002, PD-323, data-model.md §10–§11): `coll.Counters(id)` returns a `*DocumentCounters` handle (no I/O) with `Increment(ctx, name, delta, opts...)`, `Get(ctx, names...)` → `[]CounterValue{Name, Value *int64}` (request order; no names: every counter in name order; `nil` = never incremented) and `Delete(ctx, name, opts...)`, each one `DocumentService.Counters` call (a missing document is RGN-1030); on the collection `ListRevisions(ctx, id, limit, opts...)` (newest first; `limit <= 0` = all), `GetRevision(ctx, id, rev, opts...)` → `(doc, found, err)` like `FindByID`, `Revert(ctx, id, rev, opts...)` → `RevertResult{Document, Inserted}` and `ListDeletedRevisions(ctx, opts...)`. A collection of a transaction sends its `txn_id`; reads retry as reads, `Increment`/`Delete`/`Revert` as writes (R7). No `features` gate: an older server answers `UNIMPLEMENTED`.

## 5. Transactions
```go
err := client.WithTransaction(ctx, func(ctx context.Context, tx *rustegon.Transaction) error {
    acct := tx.Collection("bank.accounts")
    if _, err := acct.UpdateOne(ctx, rustegon.ID("a1"), rustegon.Inc("balance", -10)); err != nil { return err }
    _, err := acct.UpdateOne(ctx, rustegon.ID("a2"), rustegon.Inc("balance", 10))
    return err
}, rustegon.Isolation(rustegon.Serializable), rustegon.MaxRetryTime(2*time.Minute))

tx, err := client.BeginTransaction(ctx)      // manual mode
defer tx.Close(ctx)                          // rolls back if not committed
err = tx.Commit(ctx)                         // RGN-2006 → tx.Resolve(ctx) reports committed/aborted/unknown
```
Semantics: [transactions.md §5](transactions.md#5-driver-helper-semantics-normative-for-both-drivers) and `retry.yaml` R6: retryable errors of the callback or the commit roll back (best effort), back off and re-run while `now < start + MaxRetryTime` (default 2 min); RGN-2006 is resolved with `TransactionService.Status`, never by re-running blindly; a commit failing without `ErrorDetail` after it was sent counts as RGN-2006 (PD-119/PD-122); an error returned by the callback that is not a retryable `*rustegon.Error` rolls back and is returned unchanged. Heartbeats run while the transaction is active. Manual mode exposes the outcome through `Transaction.Resolve` (the .NET/Java exception-attached resolver is the same `Status` call; divergence listed in `drivers/DIVERGENCES.md`).

## 6. Sessions and consistency
**Levels and aliases (M10a lane WC; consistency.md §2, §4; PD-767, PD-769).** Besides `rustegon.Linearizable`, `BoundedStaleness` and `Follower`, the read consistency has `SessionConsistency` (the package has types named `Session` and `Snapshot`) (reads at least the session's causality token: read-your-writes, monotonic reads) and `SnapshotConsistency` (one consistent snapshot at the session's token, or now without a session). The Cassandra aliases `One`, `LocalOne`, `Quorum`, `LocalQuorum`, `EachQuorum`, `AllReplicas` (`all` in the connection string), `Serial`, `LocalSerial` are accepted wherever a level is (settings, connection string `readConsistency=`, per operation): `One`/`LocalOne` read like `Follower`, the others like `rustegon.Linearizable`; as the client-wide level, `EachQuorum`/`AllReplicas` also make write concern `all` the default when none is given. A session keeps the **largest** causality token it saw (a token never goes back). Tested by the driver's unit tests of the mapping; the server side of every level and alias by the server's tests (consistency.md §8).

`s := client.StartSession(rustegon.CausalConsistency(true))` (no I/O) propagates the `rgn-causality-token` of every operation run with `rustegon.InSession(s)`. Per-operation `ReadConsistencyOf(level, maxStaleness)` (the bound is separate from the level, PD-095), `WriteConcernOf(wc)`, `Timeout(d)` (one deadline for the operation and all its retries, PD-097).

## 7. Serialization and object mapping
- Package `rdoc`: value model (`nil`, `bool`, `int64`, `float64`, `rdoc.Decimal128`, `string`, `rdoc.Binary`, `rdoc.DateTime`, `rdoc.Timestamp`, `rdoc.ObjectID`, `rdoc.UUID`, `[]any`, `rdoc.Document`, `rdoc.Vector`, `rdoc.Counter`, `rdoc.MinKey`, `rdoc.MaxKey`); `EncodeDocument`/`DecodeDocument`/`EncodeValue`/`DecodeValue` byte-exact with RDoc v1 (data-model.md §4, canonical form); `MarshalJSON(v, rdoc.Canonical|rdoc.Extended)` and `ParseJSON`/`ParseDocumentJSON` per data-model.md §2 notes; codec errors are `*rdoc.Error` with the catalog code (1001–1004, 1040).
- `rdoc.Document` is an ordered slice of fields (field order is part of a document).
- Typed mapping (struct tags `rgn:"name"`, generics `Collection[T]`) is deferred (PD-190).

## 8. Errors and retries
- Every server or transport failure is a `*rustegon.Error` (`Code`, `Name`, `Class`, `Retryable`, `Committed *bool`, `Details`, `TraceID`, `RetryAfter`); `errors.As(err, &e)` extracts it. The hierarchy of errors-map.yaml is expressed by `ErrorClass` values, which are themselves `error`s: `errors.Is(err, rustegon.ClassQuerySyntax)` and `errors.Is(err, rustegon.ClassClient)` are both true for RGN-1010 (a class matches its descendants). Class ids are the language-neutral ids of errors-map.yaml (`ClassDuplicateKey`, `ClassCommitOutcomeUnknown`, `ClassPasswordChangeRequired` ⊂ `ClassAuthentication`, …); unknown codes → `ClassBase`; failures without `ErrorDetail` use the `transport` fallbacks. The table is the generated `errorcodes_gen.go` (constants `rustegon.Code<Name>`), PD-075.
- Argument errors (invalid settings, builder misuse) match `rustegon.ErrArgument` (conformance class `Argument`); use of a closed client, session, cursor or transaction matches `rustegon.ErrClosed` (`InvalidState`). Cancellation of the caller's context is returned as `context.Canceled` / `context.DeadlineExceeded` (wrapped), not as a `*rustegon.Error`, mirroring errors-map.yaml's cancellation rule.
- Retry policy identical to .NET/Java (`drivers/conformance/retry.yaml` R1–R10): retried only when `ErrorDetail.retryable` (or the transport fallback) says so, at most `MaxRetries` (default 1), full-jitter backoff base 10 ms, factor 2, cap 1 s, RateLimited waits at least `retry_after_ms`; reads when `RetryReads`, writes when `RetryWrites` with the same `rgn-request-id` (UUIDv7) on every attempt and never inside a transaction; RGQL text is retried as a write; DDL, transaction control, `GetMore`/`KillCursor` never alone; an Execute stream that delivered a batch is not retried; RGN-4005 on a SCRAM/X.509 session re-authenticates once and resends once outside the budget.

## 9. Observability
Structured logging through an optional `*slog.Logger` (`WithLogger`; no secrets). Every call carries `rgn-request-id`; a `traceparent` header and metrics hooks (OpenTelemetry) are deferred (PD-190).

## 10. Change streams
```go
stream, err := orders.Watch(ctx, rustegon.ChangeFilter("op = 'update' AND fullDocument.status = 'paid'"), rustegon.FullDocument(), rustegon.ResumeAfter(savedToken))
if err != nil { return err }
defer stream.Close()
for {
    ev, err := stream.Next(ctx)
    if err != nil || ev == nil { return err } // nil, nil: the server ended the stream
    handle(ev); saveToken(ev.ResumeToken)
}
```
Client API of `ChangeStreamService` (data-model.md §9, FR-CDC-001…005, PD-356; operation ids: `drivers/conformance/model.yaml`).

- **Streams.** `Watch(ctx, opts...)` on `*Collection`, `*Database` and `*Client` (the cluster). Options: `ChangeFilter(rgql)` (RGQL text over the event document), `FullDocument()`, `FullDocumentBeforeChange()`, `ResumeAfter(token)`, `ResolvedInterval(d)`. `Watch` returns once the server accepted the stream, so the errors of the open (RGN-1030, 1010, 1001, 1032, 4002) surface there and a write made right after it is delivered. The open is retried like a read; the call carries the usual headers and no deadline, and `ctx` only bounds the open (the stream outlives it). On a handle of a transaction `Watch` fails with `ErrArgument` before any I/O.
- **`*ChangeStream`.** `Next(ctx)` waits for the next `*ChangeEvent` and returns `nil, nil` when the server ended the stream; resolved checkpoints are not surfaced, they only advance `ResumeToken()` (the token of the last event returned, or of a later checkpoint passed over; before that the `ResumeAfter` value, else empty). `Close()` cancels the call and is idempotent; a later `Next` fails with `ErrClosed`. Cancelling the context of a waiting `Next` returns the context's error and ends the stream (a gRPC stream has no per-read context). **There is no automatic resume** (PD-356): after any failure (also RGN-3001/3002) the application opens a new stream with `ResumeAfter(stream.ResumeToken())`.
- **`ChangeEvent`.** `Operation` (`insert` | `update` | `delete`), `Database`, `Collection`, `ID`, `CommitTimestamp` (`HLCTimestamp`), `UpdatedFields` and `RemovedFields` (update), `FullDocument` / `FullDocumentBeforeChange` (nil unless asked for), `Reason` (`user` | `ttl`), `ResumeToken`.
- **Subscriptions.** `client.CreateSubscription(ctx, name, opts...)` → `SubscriptionInfo` and `client.DeleteSubscription(ctx, name)` → `bool` are never retried alone; `client.ListSubscriptions(ctx)` is retried like a read. Options of `CreateSubscription`: `Scope(database, collection)` (both empty: the cluster), `ChangeFilter`, `FullDocument`, `FullDocumentBeforeChange`, `Concurrent(partitions)` (`concurrent` mode, 0 = server default; without it `single`), `AckTimeout(d)`, `BatchMax(n)`, `StartAfter(token)`. In `SubscriptionInfo` an absent database, collection or filter is `""`.
- **`*SubscriptionConsumer`.** `client.Consume(ctx, name)` attaches a worker and returns once the server accepted it (unknown name: RGN-1030 there); never retried alone, no deadline. `Next(ctx)` → `*ChangeBatch` (`ID`, `Events`) or `nil, nil` at the end; `Ack(batch)` acknowledges it. `Close()` is idempotent: it ends the request stream and waits at most 5 s for the server to end the call, so the acknowledgements sent before are applied, then releases the call; afterwards `Next` / `Ack` fail with `ErrClosed`.

Resume tokens are not secrets; session tokens and passwords are never logged.

## 11. Testing (TC-DRV-GO-001…035)
| Range | Area |
|---|---|
| TC-DRV-GO-001…010 | Foundation: RDoc codec against `drivers/conformance/codec/*.yaml` (001) with property/fuzz round trips (002), SCRAM-SHA-256 + SASLprep vectors (003), error mapping and the generated table (004), connection strings `connstring.yaml` (005), AST builder vectors (006), TLS and credentials (007), test-server process fixture (008), plain-text default against a plain-text server (009) |
| TC-DRV-GO-011…020 | Client API against the real server: CRUD, cursors, RGQL, bulk, schema, transactions and `WithTransaction` (011–015), retry policy on the in-process fake server `retry.yaml` (016, PD-073; several nodes also in `nodes_test.go`, `TestFrDrv007…`), conformance runner TC-DRV-CONF-* (020) |
| TC-DRV-GO-021…025 | Object mapping (deferred, PD-190) |
| TC-DRV-GO-026…030 | Robustness: concurrency stress (026), reconnect after a server restart (027); compatibility matrix deferred (PD-119) |
| TC-DRV-GO-031…034 | Bulk import fast path `ImportDocuments` (FR-BLK-002, PD-328): `ImportCreate` over several batches with server-generated ids (031), `ImportReplaceEmpty` keeps the unique index and a non-empty target fails with RGN-1031 `reason=not_empty` (032), a duplicate `_id` fails with RGN-1005 and leaves no collection (033), `BatchBytes` 0 / 4194305 refused before any RPC (034, no server) |
| TC-DRV-GO-035 | Change streams and data subscriptions (§10, FR-CDC-001, FR-CDC-005, PD-356) against the real server: an event's database, commit timestamp and resume token, `ResumeToken()` following it, `Watch` refused on a transaction handle (`ErrArgument`), the stored definition of a subscription, the batch id kept by a redelivery, closed stream / consumer → `ErrClosed` (+ conformance `changes/`) |

Integration tests start `rustegond` from `RUSTEGON_BIN_DIR` (PD-072; the TLS node is `rustegon init --tls --client-user conf_x509` with `tls.client_cert=optional`, as the .NET/Node.js/Python fixtures; since ADR-035 the node role is a URI SAN that Go parses, PD-193 closed; the node runs with `closed_ts.target_duration_ms=0` so change events are delivered at once, PD-356; TC-DRV-GO-009 starts a default plain-text node, the switches live in `internal/testserver`, PD-191) and skip with a message without binaries (fail under `CI=true`). The conformance runner writes `conformance-results.json` (driver `go`) to `RUSTEGON_CONFORMANCE_RESULTS`; `scripts/ci-local.sh` adds it to the AC-DRV-003 comparison. Local gate: `gofmt -l`, `go vet ./...`, `go test ./...` (`-race` where cgo is available).

## 12. Acceptance
AC-DRV-007: the Go driver passes the conformance suite with results identical to .NET and Java (AC-DRV-003 report), `gofmt`/`go vet` clean, every exported identifier documented (godoc), `scripts/generate.sh` reproduces the checked-in generated code.
