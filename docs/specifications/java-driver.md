# Java Driver Specification (`com.rustegon:rustegon-driver`)

> Status: **Definitive** (API shape), baseline JDK **Definitive** (DEC-020). Implements the Driver Conceptual Model of [dotnet-driver.md §1](dotnet-driver.md#1-driver-conceptual-model-shared-with-java); passes the shared conformance suite.

## 1. Packaging and compatibility
- Maven Central coordinates (group `com.rustegon`, namespace verified on the Central Portal through the rustegon.com domain; the JPMS module and Java packages stay `io.rustegon.*`): `rustegon-driver` (core), `rustegon-driver-jackson` (Jackson-based mapper), `rustegon-driver-reactive` (Reactive Streams / Project Reactor adapters), `rustegon-driver-otel`, `rustegon-bom`.
- Baseline **Java 21**, tested on 21 and 25 (DEC-020). JPMS module `io.rustegon.driver`. Virtual threads friendly (no `synchronized` around blocking I/O; uses `ReentrantLock`).
- Dependencies: `grpc-netty-shaded`, `protobuf-java`, `slf4j-api`. Shaded where needed to avoid conflicts. Signed artifacts (GPG), sources and javadoc jars, reproducible builds (Gradle, `-Preproducible`).

## 2. Configuration
```java
RustegonClient client = RustegonClient.create(RustegonClientSettings.builder()
    .endpoints("node1.example.com:7700", "node2.example.com:7700")
    .credential(RustegonCredential.scram("app_user", passwordChars))   // .x509(keyManager) / .apiKey(key)
    .tls(TlsSettings.builder().caCertificate(Path.of("/etc/rustegon/ca.crt")).build())
    .defaultDatabase("shop")
    .readConsistency(ReadConsistency.LINEARIZABLE)
    .writeConcern(WriteConcern.MAJORITY)
    .connectionsPerEndpoint(2)
    .connectTimeout(Duration.ofSeconds(10))
    .defaultOperationTimeout(Duration.ofSeconds(30))
    .retryReads(true).retryWrites(true)
    .discoverTopology(true)                 // use the nodes the cluster announces too
    .applicationName("orders-service")
    .build());
// or RustegonClient.create("rustegon://node1:7700,node2:7700/shop?tls=true")
```
TLS (ADR-034): `tls` defaults to `false` (plain text, matching a default single node); any `tls*` option (`tlsCaFile`, `tlsServerName`, `tlsCertificateFile`/`tlsKeyFile`) or `authMechanism=X509` without an explicit `tls` turns TLS on; an explicit `tls=false` together with a `tls*` option is an error. The same rules apply to the settings object, where a `TlsSettings` (builder) with a CA, server name or client certificate turns TLS on. `rustegon://admin:pwd@localhost:7700/shop` connects in plain text; a cluster needs `tls=true` (or a `tls*` option).

Pool and node selection identical to .NET (§3 of the .NET spec): channels per endpoint, power-of-two-choices on in-flight calls, ejection with backoff, topology discovery. Several nodes (retry.yaml R9, DEC-066): a node that cannot be reached is left aside for 5–60 s and its calls go on elsewhere at once, whatever their class; a transaction and a cursor stay on the node that opened them; a write whose answer was lost is retried on its own node only, and fails with its first error when that node is gone (with a single known node the usual retries go on and the last error surfaces). The nodes the cluster announces are used as well unless `discoverTopology(false)` (R10, DEC-067; connection string `discoverTopology=false`).

"Cannot be reached" means that nothing was sent: the connect timeout expired, or the failed call never got an HTTP/2 stream on a connected transport, which gRPC reports to the call's `ClientStreamTracer` (`streamCreated`) before it writes anything. Neither the status nor its text tells (both cases are `UNAVAILABLE`), and the driver does not look at the text. Any failure after `streamCreated` counts as sent. A `Commit` that fails without `ErrorDetail` stays RGN-2006 in both cases (PD-122). A connect timeout longer than what is left of the operation timeout is cut to it (R8).

## 3. API surface
Two styles from the same objects: **synchronous** (blocking, ideal with virtual threads) and **asynchronous** (`CompletableFuture`, `Flow.Publisher` cursors).
```java
RustegonDatabase db = client.database("shop");
RustegonCollection<Order> orders = db.collection("orders", Order.class);

orders.insertOne(order);
Optional<Order> o = orders.findById(42);
try (Cursor<Order> c = orders.find(Filters.eq("status", "paid").and(Filters.gte("total", new BigDecimal("100"))))
                             .sort(Sorts.desc("createdAt")).limit(50).cursor()) {
    for (Order x : c) { … }
}
CompletableFuture<UpdateResult> f = orders.async().updateOne(Filters.id(42),
        Updates.set("status", "shipped").inc("version", 1), UpdateOptions.ifRev(o.get().rev()));

try (Cursor<SalesRow> rows = db.query("FROM orders WHERE status = $s |> GROUP BY day AGG revenue = sum(total)",
                                      Params.of("s", "paid"), SalesRow.class)) { … }

BulkWriteResult bulk = orders.bulkWrite(ops, BulkWriteOptions.unordered().atomic(AtomicMode.AUTO));
orders.counters(42).increment("views", 1);
List<Chunk> hits = db.collection("chunks", Chunk.class)
        .vectorSearch("embedding", queryVec, 10).filter(Filters.eq("lang", "it")).toList();
```
Type-safe field references are optional via annotation processor generating `Order_` metamodel (`Filters.eq(Order_.status, "paid")`).

**R1 scope (PD-069).** As for .NET (dotnet-driver.md §4 "R1 scope"; operation list `drivers/conformance/model.yaml`), and the R1 Java driver offers the **synchronous API only**: `async()` (`CompletableFuture`, `Flow.Publisher` cursors) is deferred (`Client.Async`, `Cursor.Publisher`, `drivers/DIVERGENCES.md`). `BulkWriteOptions` is the record `(ordered, atomic, chunkSize)` with `atomic(AtomicMode)` and `chunkSize(int)` withers (`AtomicMode.AUTO | ATOMIC | NON_ATOMIC`; `chunkSize` 0 = server default) (transactions.md §6, FR-BLK-001, PD-071: `Auto`, the default, leaves `BulkWriteRequest.atomic` unset = AUTO; the chunk size is sent only when set, server default 1000). Builders produce the structured AST pinned by `drivers/conformance/ast/*.json` (PD-070).

**Bulk import fast path (FR-BLK-002, PD-328).** `ImportResult importDocuments(Iterable<? extends T> documents[, ImportOptions options])` on `RustegonCollection` streams the documents (RDoc v1, the collection's codec, as insert) to `ImportService.Import`: one `ImportHeader`, then `ImportBatch` messages of at most `batchBytes` RDoc bytes (a batch is closed before a document that would push it over; a larger document goes alone). `ImportOptions` is the record `(target, generateIds, skipValidation, batchBytes)` with withers; defaults `ImportTarget.CREATE` (no `spec`: a plain collection), `generateIds = true` (ids are generated by the server, never by the driver), `skipValidation = false`, `batchBytes = 1048576`; `batchBytes` outside 1…4194304 is an `IllegalArgumentException` before any call. `ImportTarget.REPLACE_EMPTY` replaces an existing empty collection keeping its options, indexes and validator. `ImportResult` is the record `(long documents, long bytes, RTimestamp visibleAt)` (`wall` = nanoseconds). Errors go through the usual mapping (RGN-1031 with `details().get("reason")` = `not_empty`, `DuplicateKeyException` RGN-1005, RGN-1001, RGN-2009). Never retried (the input is consumed while sent; a failed import leaves nothing); the handle's timeout (`withTimeout`) is the deadline of the whole import, so long imports need a longer one; refused on a transaction handle (`IllegalStateException`).
**Counters and revisions (PD-323, FR-CNT-001, FR-REV-002).** As for .NET (dotnet-driver.md §4): `RustegonCollection<T>.counters(Object id)` returns a `DocumentCounters` handle without I/O, with `increment(String name, long delta)` (and `increment(name)` = delta 1), `get(List<String> names)` → `List<CounterValue>` (`name`, `value` `Long`, `null` = never incremented; `get()` / `get(null)` = every counter in name order) and `delete(String name)`; on the collection `listRevisions(Object id, Integer limit)` (newest first), `getRevision(Object id, String rev)` → `Optional<T>`, `revert(Object id, String rev)` → `RevertResult<T>(document, inserted)` and `listDeletedRevisions()`; a handle of a transaction runs them in it.

**Levels and aliases (M10a lane WC; consistency.md §2, §4; PD-767, PD-769).** Besides `ReadConsistency.LINEARIZABLE`, `BOUNDED_STALENESS` and `FOLLOWER`, the read consistency has `SESSION` (reads at least the session's causality token: read-your-writes, monotonic reads) and `SNAPSHOT` (one consistent snapshot at the session's token, or now without a session). The Cassandra aliases `ONE`, `LOCAL_ONE`, `QUORUM`, `LOCAL_QUORUM`, `EACH_QUORUM`, `ALL`, `SERIAL`, `LOCAL_SERIAL` are accepted wherever a level is (settings, connection string `readConsistency=`, per operation): `ONE`/`LOCAL_ONE` read like `FOLLOWER`, the others like `ReadConsistency.LINEARIZABLE`; as the client-wide level, `EACH_QUORUM`/`ALL` also make write concern `all` the default when none is given. A session keeps the **largest** causality token it saw (a token never goes back). Tested by the driver's unit tests of the mapping; the server side of every level and alias by the server's tests (consistency.md §8).

## 4. Transactions
```java
long newBalance = client.withTransaction(TransactionOptions.serializable().maxRetryTime(Duration.ofMinutes(2)), txn -> {
    var accounts = txn.collection("bank.accounts", Account.class);
    Account a = accounts.findById("a1").orElseThrow();
    accounts.updateOne(Filters.id("a1"), Updates.inc("balance", -10));
    accounts.updateOne(Filters.id("a2"), Updates.inc("balance", 10));
    return a.balance() - 10;
});
try (Transaction tx = client.beginTransaction()) { … tx.commit(); }   // close() rolls back if not committed
client.beginTransaction(TransactionOptions.defaults().label("nightly import"));   // name in SHOW TRANSACTIONS, ≤ 128 bytes
client.async().withTransaction(opts, txn -> CompletableFuture…);
```
Same retry semantics as .NET (transactions.md §5).

## 5. Serialization and mapping
- Core codec: `RDocWriter`/`RDocReader` over `ByteBuffer` (pooled direct buffers).
- Built-in mapper (no reflection-heavy libraries): **records** and POJOs via `MethodHandles` + generated codecs from annotation processor (`@RustegonDocument`) for zero-reflection mapping; annotations `@RgnId`, `@RgnField`, `@RgnIgnore`, `@RgnRev`, `@RgnVector(dims)`, `@RgnGeoPoint`, `@RgnCounter`, `@RgnDiscriminator`.
- Type mapping: `long/int/short`→int64, `double/float`→float64, `BigDecimal`→decimal128 (precision ≤ 34 digits, else `IllegalArgumentException`), `String`, `byte[]`→binary, `Instant`/`OffsetDateTime`/`ZonedDateTime`→datetime (ms precision; sub-ms truncation documented), `UUID`→uuid, `ObjectId`, `float[]`→vector_f32, `List`, `Map<String,?>`, enums, `Optional` fields, sealed interfaces with discriminator.
- `RDocument` (ordered `Map<String,Object>`) for schemaless use; JSON interop via `RDocument.parse/ toJson`.
- Jackson module optional for teams standardizing on Jackson annotations.
- Mapping details (*Provisional*, PD-111…PD-113): a `null` `_id` and an empty `Optional` are omitted, other nulls are written; unknown fields are ignored when read (missing fields give `null`/zero/`Optional.empty()`); without `@RgnId` a property named `id` is `_id`, written first; `@RgnRev` (`String` ← `_rev`) and `@RgnCounter` (`long` ← counter) are read-only; `OffsetDateTime`/`ZonedDateTime` are read back at UTC; `@RgnVector(dims)` on `float[]`, `@RgnGeoPoint` on `double[] {lon, lat}` (GeoJSON point); the discriminator (`@RgnDiscriminator(field = "_type")` on the sealed root, value = subtype simple name or `@RgnDiscriminator("…")`) follows `_id`. The processor is the separate artifact `com.rustegon:rustegon-processor` (JDK only); it generates `<Type>_RgnCodec` and the metamodel `<Type>_` (top-level field names); without it `Mapper` builds the same codec with `MethodHandles`.

## 6. Errors and retries
Unchecked exception hierarchy mirroring .NET: `RustegonException` (`code()`, `name()`, `isRetryable()`, `committed()`, `details()`, `traceId()`) → `DuplicateKeyException`, `DocumentValidationException`, `TransactionConflictException`, `TransactionAbortedException`, `CommitOutcomeUnknownException`, `AuthenticationException`, `AuthorizationException`, `UnavailableException`, `RateLimitedException`, `RustegonTimeoutException`, `RustegonServerException`, `QuerySyntaxException`. Retry policy identical to .NET. As in .NET, `QuerySyntaxException` is a subclass of `RustegonClientException` (client errors not mapped to a more specific class) and `PasswordChangeRequiredException` of `AuthenticationException` (PD-076); the complete table is `drivers/conformance/errors-map.yaml` and the driver compiles the generated `drivers/conformance/generated/ErrorCodes.java` (package `io.rustegon.driver.errors`) as is (PD-075).

## 7. Change streams & subscriptions
*Provisional (PD-356)*, the same shape in the six drivers ([data-model.md §9](data-model.md), `ChangeStreamService`); blocking like the rest of the R1 API. Typed events, a `Flow.Publisher` variant and a worker helper are not part of R1.
- `RustegonCollection.watch(ChangeStreamOptions)`, `RustegonDatabase.watch`, `RustegonClient.watch` (cluster) → `ChangeStream` (`AutoCloseable`). `ChangeStreamOptions` (record with `defaults()` and one deriving method per field): `filter` (RGQL text over the event document), `fullDocument`, `fullDocumentBeforeChange`, `resumeAfter` (`byte[]`), `resolvedInterval`. The call returns once the server accepted the stream, so its errors (RGN-1030, 1010, 1001, 1032, 4002) surface there and a later write is delivered; opening is retried like a read; the stream has no deadline; on a transaction handle it throws `IllegalArgumentException` before any I/O. `next()` waits and returns `null` when the server ends the stream; resolved checkpoints are not surfaced and only advance `resumeToken()`; `close()` cancels the call, is idempotent and may come from another thread (it ends a waiting `next()`); a later `next()` throws `IllegalStateException`. An interrupt of the waiting thread is a `CancellationException` (interrupt flag kept, stream still open). **No automatic resume**: after an error, also RGN-3001/3002, open a new stream with `resumeAfter` = the last `resumeToken()`.
- `ChangeEvent` (record): `operation`, `database`, `collection`, `id`, `commitTimestamp` (`RTimestamp`), `updatedFields`, `removedFields`, `fullDocument`, `fullDocumentBeforeChange` (`RDocument`, `null` when absent), `reason`, `resumeToken`.
- Subscriptions on the client: `createSubscription(name, SubscriptionOptions)` (`database`, `collection`, `filter`, `fullDocument`, `fullDocumentBeforeChange`, `concurrent(partitions)` else single mode, `ackTimeout`, `batchMax`, `startAfter`) → `SubscriptionInfo` (never retried alone), `deleteSubscription(name)` → `boolean` (never retried alone), `listSubscriptions()` (retried like a read), `consume(name)` → `SubscriptionConsumer` (never retried alone; RGN-1030 for an unknown name; no deadline). `next()` → `ChangeBatch(id, events)` or `null`, `ack(batch)`; `close()` is idempotent, ends the request stream and waits at most 5 s for the server to end the call, so the acknowledgements sent before are applied; afterwards `next()` / `ack()` throw `IllegalStateException`.

## 8. Observability
SLF4J logging (no secrets), OpenTelemetry instrumentation module (spans, metrics), JMX MBean for pool stats (optional).

## 9. Testing (TC-DRV-JAVA-001…036)
JUnit 5; jqwik property tests for codecs; Testcontainers integration (single + 3-node); conformance suite runner; toxiproxy reconnect tests; concurrency stress with platform and virtual threads; compatibility matrix; JPMS and shaded-jar smoke tests; coverage (JaCoCo) ≥ 80 %.

Id ranges as in dotnet-driver.md §11: TC-DRV-JAVA-001…010 foundation (codec vectors, exceptions and the generated table, SCRAM/SASLprep, connection strings, TLS, test-server fixture), 011…020 client API (CRUD, cursors, RGQL, bulk, schema, transactions, retries on the fake server, credentials, conformance runner), 021…025 mapping (annotation processor, records/POJOs, type mapping, sealed hierarchies), 026…030 packaging and robustness (JPMS, shaded jar, reproducible build, stress with platform and virtual threads, reconnect), 031…034 bulk import fast path (`importDocuments`, FR-BLK-002: CREATE in several batches with server-generated ids, REPLACE_EMPTY keeping a unique index and refusing a non-empty target, duplicate `_id` leaving no collection, `batchBytes` range), 035 counters and revisions (`drivers/java/TESTS.md`), 036 change streams and subscriptions (FR-CDC-001, FR-CDC-005, PD-356) beyond the shared cases TC-DRV-CONF-CHANGES-001…007: an event's database, commit timestamp and resume token, the stream's token following it, `watch` refused on a transaction handle, the stored definition of a subscription, the batch id kept by a redelivery, a closed stream and consumer. R1 uses the `RUSTEGON_BIN_DIR` process fixture (PD-072) and the `retry.yaml` fake server (PD-073); tested on JDK 21 and 25 (DEC-020).

## 10. Acceptance
AC-DRV-002: conformance suite passes on JDK 21/25; javadoc with no warnings (`-Xdoclint:all`); artifacts pass Maven Central validation (signatures, POM metadata); samples compile in CI.

## 11. Cross-driver consistency rules (both drivers)
Same method names modulo language conventions (`FindByIdAsync` ↔ `findById`), same default values, same retry/backoff parameters, same connection string grammar, same exception names, same error-code → exception mapping (table generated from `proto/errors.yaml` for both), same conformance YAML tests. Divergences must be listed in `drivers/DIVERGENCES.md` with justification.
