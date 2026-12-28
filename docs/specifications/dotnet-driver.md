# .NET Driver Specification (`Rustegon.Driver`)

> Status: **Definitive** (API shape), target frameworks **Definitive** (DEC-020). Conceptual parity with the Java driver is mandatory: both implement the same **Driver Conceptual Model** (§1) and pass the shared conformance suite (`drivers/conformance/`).

## 1. Driver Conceptual Model (shared with Java)
| Concept | .NET | Java |
|---|---|---|
| Client (thread-safe, long-lived, owns pool) | `RustegonClient` | `RustegonClient` |
| Settings / builder | `RustegonClientSettings` | `RustegonClientSettings.builder()` |
| Database handle | `IRustegonDatabase` | `RustegonDatabase` |
| Collection handle (typed) | `IRustegonCollection<T>` | `RustegonCollection<T>` |
| Table handle | `IRustegonTable<TRow>` | `RustegonTable<R>` |
| Time series handle | `IRustegonTimeSeries<T>` | `RustegonTimeSeries<T>` |
| Session (causal consistency) | `IClientSession` | `ClientSession` |
| Transaction | `ITransaction` + `WithTransactionAsync` | `Transaction` + `withTransaction` |
| Query builder / RGQL | `Rgql.Query(...)`, `collection.Query()` | `Rgql.query(...)`, `collection.query()` |
| Cursor | `IAsyncCursor<T>` / `IAsyncEnumerable<T>` | `Cursor<T>` (Iterable + `Flow.Publisher`) |
| Change stream | `IChangeStream` | `ChangeStream<T>` |
| Errors | `RustegonException` hierarchy | `RustegonException` hierarchy |
| Codec | `IRDocCodec<T>` | `RDocCodec<T>` |

## 2. Packaging and compatibility
- NuGet packages: `Rustegon.Driver` (core), `Rustegon.Driver.Linq` (LINQ provider, M15/SHOULD), `Rustegon.Driver.DependencyInjection` (`IServiceCollection.AddRustegon(...)`), `Rustegon.Driver.OpenTelemetry`.
- Target: `net10.0` only (DEC-020; `net8.0` dropped because it reaches end of support on 2026-11-10, before the first release; later LTS frameworks are added as they ship). Nullable reference types enabled; trimming/AOT compatible (source-generated codecs, no reflection emit).
- Dependencies: `Grpc.Net.Client`, `Google.Protobuf`, `Microsoft.Extensions.Logging.Abstractions`, `System.Diagnostics.DiagnosticSource`. No Newtonsoft.
- Semantic versioning; driver major = protocol major. Strong-named, signed, SourceLink, deterministic builds. *Provisional (PD-117, PD-118)*: strong name from the checked-in `drivers/dotnet/Rustegon.snk`; `AssemblyVersion` changes only with breaking releases; SDK package validation on every pack (baseline = latest release once one exists); symbols as `.snupkg`; NuGet author signing is a release step that needs the project certificate.

## 3. Connection and configuration
```csharp
var client = new RustegonClient(new RustegonClientSettings
{
    Endpoints = { "node1.example.com:7700", "node2.example.com:7700" },
    Credential = RustegonCredential.Scram("app_user", passwordSecret),   // or .X509(cert) / .ApiKey(key)
    Tls = new TlsSettings { CaCertificatePath = "/etc/rustegon/ca.crt" },
    DefaultDatabase = "shop",
    ReadConsistency = ReadConsistency.Linearizable,
    WriteConcern = WriteConcern.Majority,
    ConnectionsPerEndpoint = 2,                // HTTP/2 multiplexes streams per connection
    MaxConcurrentStreamsPerConnection = 200,
    ConnectTimeout = TimeSpan.FromSeconds(10),
    DefaultOperationTimeout = TimeSpan.FromSeconds(30),
    RetryReads = true, RetryWrites = true,
    DiscoverTopology = true,                   // also use the nodes the cluster announces
    ApplicationName = "orders-service",
});
// or: new RustegonClient("rustegon://node1:7700,node2:7700/shop?tls=true&authMechanism=SCRAM-SHA-256&appName=orders")
```
- TLS (ADR-034): `tls` defaults to `false` (plain text, matching a default single node); any `tls*` option (`tlsCaFile`, `tlsServerName`, `tlsCertificateFile`/`tlsKeyFile`) or `authMechanism=X509` without an explicit `tls` turns TLS on; an explicit `tls=false` together with a `tls*` option is an error. The same rules apply to the settings object, where a `TlsSettings` with a CA, server name or client certificate turns TLS on. `rustegon://admin:pwd@localhost:7700/shop` connects in plain text; a cluster needs `tls=true` (or a `tls*` option).
- Connection string scheme `rustegon://` (and `rustegon+srv://` for DNS SRV seed). Passwords in connection strings are accepted but discouraged (analyzer warning in docs); `Credential` object preferred.
- **Pool**: per endpoint `ConnectionsPerEndpoint` `GrpcChannel`s (SocketsHttpHandler, `EnableMultipleHttp2Connections=true`); node selection: power-of-two-choices on in-flight requests. Several endpoints (retry.yaml R9, DEC-066): a node that cannot be reached (or answers `RGN-3004`) is left aside for 5 s, doubled at each failure in a row up to 60 s, and its calls go on elsewhere at once; a transaction and a cursor stay on the node that opened them; a write whose answer was lost is retried on its own node only, and fails with its first error when that node is gone. The nodes the cluster announces are used as well unless `DiscoverTopology = false` / `discoverTopology=false` (R10, DEC-067): asked with `GetServerInfo` after a successful call, at most every 60 s, waiting at most 5 s and never failing that call. The channels of a node that is no longer announced get no new calls and close with the client.
- **"Could not connect" (nothing sent) versus "connection lost"**: decided on the exception attached to the gRPC status, never on its text. The dial of Grpc.Net attaches a bare `SocketException` or `TimeoutException`; the dial of `SocketsHttpHandler` (used when `Tls.ServerName` is set, and to reconnect) is an `HttpRequestException` whose `HttpRequestError` is `NameResolutionError`, `ConnectionError` or `SecureConnectionError`, or a cancelled call with the connect timeout inside. Everything else counts as sent.
- Keepalive 30 s; automatic reconnect; session tokens refreshed on `RGN-4005`. *Provisional (PD-119)*: a channel whose connection failed reconnects with gRPC's exponential backoff capped at 5 s; calls made meanwhile fail fast with `UnavailableException` (RGN-3002).

## 4. API surface (core)
```csharp
IRustegonDatabase db = client.GetDatabase("shop");
IRustegonCollection<Order> orders = db.GetCollection<Order>("orders");

await orders.InsertOneAsync(order, ct);
Order? o = await orders.FindByIdAsync(42, ct);
var page = orders.Find(Filter.Eq(x => x.Status, "paid") & Filter.Gte(x => x.Total, 100m))
                 .Sort(Sort.Descending(x => x.CreatedAt)).Limit(50);
await foreach (var item in page.ToAsyncEnumerable(ct)) { … }

UpdateResult r = await orders.UpdateOneAsync(Filter.Id(42),
                    Update.Set(x => x.Status, "shipped").Inc(x => x.Version, 1),
                    new UpdateOptions { IfRev = o!.Rev }, ct);

// RGQL with parameters (never string interpolation)
await foreach (var row in db.QueryAsync<SalesRow>(
    "FROM orders WHERE status = $s |> GROUP BY day AGG revenue = sum(total)",
    new RDocument { { "s", "paid" } }).WithCancellation(ct)) { … }   // PD-096: RDocument parameters (AOT-safe)

BulkWriteResult bulk = await orders.BulkWriteAsync(ops, new BulkWriteOptions { Ordered = false, Atomic = AtomicMode.Auto }, ct);

await orders.Counters(42).IncrementAsync("views", 1, ct);

var hits = await db.GetCollection<Chunk>("chunks").VectorSearch(x => x.Embedding, queryVec, k: 10)
                   .Where(Filter.Eq(x => x.Lang, "it")).ToListAsync(ct);
```
All I/O methods are `async` returning `Task`/`ValueTask`/`IAsyncEnumerable`, accept `CancellationToken`, no sync-over-async. Synchronous counterparts are **not** provided (documented decision; avoids thread-pool starvation).

**R1 scope (PD-069).** The operation list with stable ids, the R1/deferred status of each and the member names of both drivers is `drivers/conformance/model.yaml`. R1 exposes what the M4 server serves: client/settings/credentials, databases, collections and indexes, CRUD by id and by filter, `Find` with sort/limit/skip/projection/batch size, cursors, RGQL with parameters, bulk writes by id, sessions as causality-token pass-through, interactive transactions and `WithTransactionAsync`, `ChangePasswordAsync` (PD-076). Change streams and data subscriptions are served since M8a (§10, PD-356). Tables, time series, vector search, LINQ, the typed pipeline builder and DNS SRV come back additively with their server milestones, gated on `GetServerInfo.features`; they are not stubbed. Filter, update, sort and projection builders produce the structured AST (`query_ast.proto`), never RGQL text; the exact output is pinned by `drivers/conformance/ast/*.json` (PD-070). `BulkWriteOptions` has `Ordered`, `Atomic` (`AtomicMode.Auto | Atomic | NonAtomic`) and `ChunkSize` (`int?`, positive) (transactions.md §6, FR-BLK-001, PD-071: `Auto`, the default, leaves `BulkWriteRequest.atomic` unset = AUTO; the chunk size is sent only when set, server default 1000); inside a transaction the bulk is atomic whatever the mode. All divergences: `drivers/DIVERGENCES.md`.

**Counters and revisions (PD-323, FR-CNT-001, FR-REV-002).** Delivered in R1, without a `features` gate (an older server answers `UNIMPLEMENTED`): `IRustegonCollection<T>.Counters(id)` returns an `IDocumentCounters` handle without I/O, with `IncrementAsync(name, delta = 1)`, `GetAsync(names?)` → `IReadOnlyList<CounterValue>` (`Name`, `Value` `long?`, null = never incremented; no names = every counter in name order) and `DeleteAsync(name)`, each one `DocumentService.Counters` call; on the collection `ListRevisionsAsync(id, limit?)` (newest first), `GetRevisionAsync(id, rev)` (`T?`), `RevertAsync(id, rev)` → `RevertResult<T>(Document, Inserted)` and `ListDeletedRevisionsAsync()`. Ids are encoded as in `FindByIdAsync`, documents decoded with the collection's `T`; a handle of a transaction sends its `txn_id`. Counter and revision statements of RGQL go through `QueryAsync`.

**Bulk import fast path (FR-BLK-002, PD-328).** `Task<ImportResult> ImportDocumentsAsync(IEnumerable<T> documents, ImportOptions? options = null, CancellationToken ct = default)` and the same with `IAsyncEnumerable<T>` stream the documents to `ImportService.Import` (client streaming: one `ImportHeader`, then `ImportBatch` messages of RDoc v1 encoded by the document codec, as inserts are). `ImportOptions`: `Target` (`ImportTarget.Create`, the default: the collection must not exist and is created plain, no `spec`; `ImportTarget.ReplaceEmpty`: an existing empty collection, replaced with the same options, indexes and validator), `GenerateIds` (default `true`; the server generates missing `_id`s, never the driver), `SkipValidation` (default `false`), `BatchBytes` (RDoc bytes per `ImportBatch`, default 1 MiB, valid 1…4 194 304 = `ImportOptions.MaxBatchBytes`, otherwise `ArgumentOutOfRangeException` before any RPC; a batch is closed before a document that would push it over, a larger document goes alone), plus `Timeout`/`Session` of every operation. `ImportResult(long Documents, long Bytes, HlcTimestamp VisibleAt)`, `HlcTimestamp(ulong WallNanos, uint Logical)`. Nothing is visible until the end, then everything at `VisibleAt`; a failure leaves nothing (RGN-1031 `reason=not_empty` for a non-empty target, RGN-1005 duplicates, RGN-1001 missing `_id` without `GenerateIds`, RGN-2009 `reason=cluster_mode`). Never retried by the retry policy (the input is consumed); the per-operation `Timeout` (default `DefaultOperationTimeout`) bounds the whole import, so long imports need a longer one. Not transactional (`NotSupportedException` on a transaction handle). No `NON_ATOMIC` fallback.

## 5. Transactions
```csharp
var result = await client.WithTransactionAsync(async (txn, ct) =>
{
    var acct = await txn.Collection<Account>("bank.accounts").FindByIdAsync("a1", ct);
    await txn.Collection<Account>("bank.accounts").UpdateOneAsync(Filter.Id("a1"), Update.Inc(x => x.Balance, -10), ct);
    await txn.Collection<Account>("bank.accounts").UpdateOneAsync(Filter.Id("a2"), Update.Inc(x => x.Balance, 10), ct);
    return acct!.Balance - 10;
}, new TransactionOptions { Isolation = IsolationLevel.Serializable, MaxRetryTime = TimeSpan.FromMinutes(2), Label = "transfer" }, ct);

await using ITransaction tx = await client.BeginTransactionAsync(ct: ct);   // manual mode
… await tx.CommitAsync(ct);  // DisposeAsync rolls back if not committed
```
Semantics: [transactions.md §5](transactions.md#5-driver-helper-semantics-normative-for-both-drivers). `CommitOutcomeUnknownException` resolved via `TxnStatus` automatically inside `WithTransactionAsync`; in manual mode exposed to the caller with `ResolveAsync()` helper. `TransactionOptions.Label` (at most 128 bytes, checked by the server) is the name `SHOW TRANSACTIONS` shows.

## 6. Sessions and consistency
**Levels and aliases (M10a lane WC; consistency.md §2, §4; PD-767, PD-769).** Besides `ReadConsistency.Linearizable`, `BoundedStaleness` and `Follower`, the read consistency has `Session` (reads at least the session's causality token: read-your-writes, monotonic reads) and `Snapshot` (one consistent snapshot at the session's token, or now without a session). The Cassandra aliases `One`, `LocalOne`, `Quorum`, `LocalQuorum`, `EachQuorum`, `All`, `Serial`, `LocalSerial` are accepted wherever a level is (settings, connection string `readConsistency=`, per operation): `One`/`LocalOne` read like `Follower`, the others like `ReadConsistency.Linearizable`; as the client-wide level, `EachQuorum`/`All` also make write concern `all` the default when none is given. A session keeps the **largest** causality token it saw (a token never goes back). Tested by the driver's unit tests of the mapping; the server side of every level and alias by the server's tests (consistency.md §8).

`await using var session = await client.StartSessionAsync(new SessionOptions { CausalConsistency = true })` — propagates causality tokens automatically. Per-operation overrides: `new FindOptions { ReadConsistency = ReadConsistency.BoundedStaleness, MaxStaleness = TimeSpan.FromSeconds(5) }` (the level and its bound are separate, as in the settings, the connection string, Java and the proto; PD-095), `new InsertOptions { WriteConcern = WriteConcern.All }`, `Timeout` on every options type (one deadline for the operation including its retries, PD-097); Cassandra aliases via `ConsistencyLevel.LocalQuorum` on table operations.

## 7. Serialization and object mapping
- `RDocWriter`/`RDocReader` (span-based, zero-copy reads from pooled buffers via `ArrayPool<byte>`/`IBufferWriter<byte>`).
- **Source generator** `[RustegonDocument]` on POCO/records generates `IRDocCodec<T>` (AOT friendly). Fallback reflection-based codec (opt-in, not trimming-safe).
- Attributes: `[RgnId]`, `[RgnField("name")]`, `[RgnIgnore]`, `[RgnRev]`, `[RgnVector(768)]`, `[RgnGeoPoint]`, `[RgnCounter]`. Naming policy (camelCase default).
- Type mapping: `long/int/short`→int64, `double/float`→float64, `decimal`→decimal128, `string`, `byte[]`/`ReadOnlyMemory<byte>`→binary, `DateTime`(UTC enforced)/`DateTimeOffset`→datetime, `Guid`→uuid, `ObjectId` struct, `float[]`/`ReadOnlyMemory<float>`→vector_f32, `List<T>`/arrays, `Dictionary<string,T>`, enums (string by default), nullable, records/init-only setters, polymorphism via `[RgnDiscriminator]`.
- `RDocument` (dynamic, ordered dictionary) for schemaless access; `JsonElement` interop (`RDocument.FromJson/ToJson`).
- LINQ-like **expression-based filter builder** (`Filter.Eq(x => x.A.B, v)`) translates to AST; unsupported expressions throw `NotSupportedException` at build time.

## 8. Errors and retries
- `RustegonException` (base: `Code`, `Name`, `IsRetryable`, `Committed`, `Details`, `TraceId`) → `RustegonClientException` (InvalidArgument, Syntax…), `DuplicateKeyException`, `DocumentValidationException`, `TransactionConflictException`, `TransactionAbortedException`, `CommitOutcomeUnknownException`, `AuthenticationException`, `AuthorizationException`, `UnavailableException`, `RateLimitedException`, `TimeoutException` (maps 5006/2003), `RustegonServerException` (5xxx).
- Automatic retry (once by default, `MaxRetries` ⚙) for: retryable reads on any retryable code; writes only when `RetryWrites` and idempotent (request id dedup guaranteed) and not in a txn. Backoff full-jitter (10 ms base, 1 s cap).
- Never retry: `CommitOutcomeUnknown` blindly, non-retryable codes.
- The exact code → exception table of both drivers is `drivers/conformance/errors-map.yaml` (PD-075): `RustegonClientException` has the subclass `QuerySyntaxException` (RGN-1010/1011/1012), `PasswordChangeRequiredException` derives from `AuthenticationException` (PD-076), unknown codes map to `RustegonException`, failures without `ErrorDetail` use the listed transport fallbacks. The driver compiles the generated `drivers/conformance/generated/ErrorCodes.g.cs` (namespace `Rustegon.Driver.Errors`) as is. The retry rules are pinned by `drivers/conformance/retry.yaml` (R1–R10): an operation is retried only when the failure's `ErrorDetail.retryable` is true.

## 9. Observability
`ILogger<RustegonClient>` structured logs (no secrets), `ActivitySource("Rustegon.Driver")` spans per operation (W3C propagation into `traceparent`), `Meter("Rustegon.Driver")` metrics (operation duration, pool in-use, retries).

## 10. Change streams
```csharp
await using IChangeStream stream = await orders.WatchAsync(
    new ChangeStreamOptions { Filter = "op = 'update' AND fullDocument.status = 'paid'", FullDocument = true, ResumeAfter = savedToken }, ct);
while (await stream.NextAsync(ct) is { } ev) { Handle(ev); SaveToken(ev.ResumeToken); }
```
Client API of `ChangeStreamService` (data-model.md §9, FR-CDC-001…005, PD-356; member names: `drivers/conformance/model.yaml`).

- **Streams.** `WatchAsync(ChangeStreamOptions?)` on `IRustegonCollection<T>`, `IRustegonDatabase` and `RustegonClient` (the cluster). Options: `Filter` (RGQL text over the event document), `FullDocument`, `FullDocumentBeforeChange`, `ResumeAfter` (token bytes), `ResolvedInterval`. The call returns once the server accepted the stream, so the errors of the open (RGN-1030, 1010, 1001, 1032, 4002) surface there and a write made right after it is delivered. The open is retried like a read; the call carries the usual headers and no deadline, and the cancellation token of `WatchAsync` only cancels the open. On a handle of a transaction `WatchAsync` throws `NotSupportedException` before any I/O, like every other non-transactional operation of this driver.
- **`IChangeStream`.** `NextAsync` waits for the next `ChangeEvent` and returns null when the server ended the stream; resolved checkpoints are not surfaced, they only advance `ResumeToken` (the token of the last event returned, or of a later checkpoint passed over; before that `ResumeAfter`, else empty). `DisposeAsync` cancels the call and is idempotent; a later `NextAsync` throws `ObjectDisposedException`. Cancelling the token of a waiting `NextAsync` throws `OperationCanceledException` and ends the stream. **There is no automatic resume** (PD-356): after any failure (also RGN-3001/3002) the application opens a new stream with `ResumeAfter` = the last `ResumeToken`.
- **`ChangeEvent`.** `Operation` (`insert` | `update` | `delete`), `Database`, `Collection`, `Id`, `CommitTimestamp` (`HlcTimestamp`), `UpdatedFields` and `RemovedFields` (update), `FullDocument` / `FullDocumentBeforeChange` (when asked for), `Reason` (`user` | `ttl`), `ResumeToken`. Events carry `RDocument`s; they are not mapped to `T`.
- **Subscriptions.** `RustegonClient.CreateSubscriptionAsync(name, SubscriptionOptions?)` → `SubscriptionInfo` and `DeleteSubscriptionAsync(name)` → `bool` are never retried alone; `ListSubscriptionsAsync()` is retried like a read. `SubscriptionOptions`: `Database`, `Collection`, `Filter`, the two image flags, `ConcurrentPartitions` (a value = `concurrent` mode, 0 = server default; null = `single`), `AckTimeout`, `BatchMax`, `StartAfter`.
- **`ISubscriptionConsumer`.** `RustegonClient.ConsumeAsync(name)` attaches a worker and returns once the server accepted it (unknown name: RGN-1030 there); never retried alone, no deadline. `NextAsync` → `ChangeBatch` (`Id`, `Events`) or null at the end; `AckAsync(batch)` acknowledges it. `DisposeAsync` is idempotent: it ends the request stream and waits at most 5 s for the server to end the call, so the acknowledgements sent before are applied, then releases the call; afterwards `NextAsync` / `AckAsync` throw `ObjectDisposedException`.

Resume tokens are not secrets; session tokens and passwords are never logged.

## 11. Testing (TC-DRV-NET-001…034)
Unit tests (xUnit) for codecs (property-based with FsCheck), filter translation golden tests, retry policy with fake transport; integration tests with Testcontainers (`rustegon/rustegon` image) single node and 3-node; conformance suite runner (`drivers/conformance/*.yaml`); reconnect tests (kill node, network drop via toxiproxy); concurrency stress (1000 concurrent ops, no deadlocks, pool limits honoured); AOT publish smoke test; compatibility matrix vs server N−2..N+1 (deferred until a second server version exists, PD-119). Coverage ≥ 80 %.

**Id ranges** (shared with TC-DRV-JAVA-*):

| Range | Area |
|---|---|
| TC-DRV-NET-001…010 | Foundation: RDoc codec against `drivers/conformance/codec/*.yaml`, exceptions and the generated error table, SCRAM-SHA-256 + SASLprep (PD-074), connection-string parser (`connstring.yaml`), channels/TLS, test-server process fixture (PD-072) |
| TC-DRV-NET-011…020 | Client API: CRUD, cursors, RGQL, bulk, schema, transactions and `WithTransactionAsync` (transactions.md §5), retry policy on the fake server (`retry.yaml`, PD-073), credentials, node selection, conformance runner (TC-DRV-CONF-*) |
| TC-DRV-NET-021…025 | Object mapping: source generator, attributes, type mapping, polymorphism, reflection fallback |
| TC-DRV-NET-026…030 | Packaging and robustness: AOT/trimming publish, package validation, concurrency stress, reconnect (process kill and restart on the same data directory), compatibility matrix |
| TC-DRV-NET-031 | Bulk import fast path `ImportDocumentsAsync` (FR-BLK-002, PD-328): `Create` over several batches with server-generated ids, `ReplaceEmpty` keeping a unique index, RGN-1031 `not_empty` and RGN-1005 leaving nothing, `BatchBytes` validation before any RPC |
| TC-DRV-NET-033 | Change streams and data subscriptions (§10, FR-CDC-001, FR-CDC-005, PD-356) against `rustegond`: an event's database, commit timestamp and resume token, `IChangeStream.ResumeToken` following it, `WatchAsync` refused on a transaction's handle, the stored definition of a subscription, the batch id kept by a redelivery, disposed stream / consumer → `ObjectDisposedException` (+ conformance `changes/`) |
| TC-DRV-NET-034 | Several endpoints (§3, retry.yaml R9–R10, DEC-066, DEC-067) beyond the shared scenarios: ejection 5 → 60 s, a lost write whose node is gone, a lost commit resolved by another node, announced nodes coming and going, a shared login on an unreachable node, an import that moves on, a failed discovery, and on real sockets which failures count as "never connected" |

R1 (PD-072, PD-073): integration tests start `rustegond` from `RUSTEGON_BIN_DIR` (Testcontainers from M14a); retry behaviour is tested against an in-process fake gRPC server scripted by `drivers/conformance/retry.yaml`; toxiproxy comes later.

## 12. Acceptance
AC-DRV-001: all conformance tests pass; public API documented (XML docs, no CS1591 warnings); samples compile in CI; NuGet package validation (`Microsoft.DotNet.PackageValidation`) passes.
