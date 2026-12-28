# Node.js Driver Specification (`@rustegon/driver`)

> Status: **Provisional** (API shape; PD-160…PD-162), requirement FR-DRV-004, first driver of DEC-014 after .NET and Java. Implements the Driver Conceptual Model of [dotnet-driver.md §1](dotnet-driver.md#1-driver-conceptual-model-shared-with-java) and passes the shared conformance suite (`drivers/conformance/`) with results identical to .NET and Java (AC-DRV-003). Exceptions to the cross-driver rules are listed in `drivers/DIVERGENCES.md` §3.

## 1. Conceptual model
| Concept | Node.js |
|---|---|
| Client (long-lived, safe for concurrent use, owns the channel pool) | `RustegonClient` |
| Settings | `ClientOptions` object and/or `rustegon://` connection string → `ResolvedSettings` |
| Database handle | `Database` (`client.db(name?)`) |
| Collection handle (typed) | `Collection<T>` (`db.collection<T>(name, codec?)`) |
| Session (causal consistency) | `ClientSession` (`client.startSession()`) |
| Transaction | `Transaction` + `client.withTransaction(callback, options)` |
| Query builder / RGQL | `Filter`, `Update`, `Sort`, `Projection`, `IndexKeys`; `db.query(rgql, params)` |
| Cursor | `Cursor<T>` (`AsyncIterable<T>`, `AsyncDisposable`) |
| Change stream | `ChangeStream` (`next()`, `resumeToken`, `close()`), `SubscriptionConsumer` (`next()`, `ack(batch)`, `close()`) (§10) |
| Errors | `RustegonError` hierarchy (§6) |
| Codec | `encodeDocument`/`decodeDocument`, `DocumentCodec<T>` (§5) |

Tables, time series, vector search, the typed pipeline builder and DNS SRV seeds are deferred exactly as for .NET and Java (PD-069, `model.yaml`).

## 2. Packaging and compatibility
- npm package `@rustegon/driver` (public, version 0.1.0, aligned with the .NET and Java drivers). ESM only (`"type": "module"`), TypeScript declarations included, `sideEffects: false`.
- Baseline **Node.js 20** (`engines`); developed and tested on Node 24. The sources are TypeScript with erasable syntax only, so the tests run directly under `node --test` without a build step; `npm run build` emits `dist/` for packaging.
- Runtime dependencies: `@grpc/grpc-js` (transport) and `@bufbuild/protobuf` (messages). The protobuf-es code generated from `<repo>/proto` is checked in under `src/generated/` and regenerated with `npm run generate` (PD-161). No other runtime dependency (SCRAM, SASLprep, xxh3 and Decimal128 are implemented in the driver).
- Semantic versioning; driver major = protocol major (as .NET/Java).

## 3. Connection and configuration
```ts
import { RustegonClient } from '@rustegon/driver';

// DEC-014: host, port, user, password, database. The options object overrides the string,
// so the password can stay out of it (preferred: it is never logged).
const client = await RustegonClient.connect('rustegon://app_user@db1:7700/shop', { password });

const client2 = await RustegonClient.connect({
  hosts: ['node1.example.com:7700', 'node2.example.com:7700'],
  user: 'app_user', password,                         // or apiKey: 'rgn_…' / authMechanism: 'X509'
  tlsCaFile: '/etc/rustegon/ca.crt',                  // any tls* option turns TLS on (ADR-034)
  database: 'shop',
  readConsistency: 'linearizable', writeConcern: 'majority',
  connectionsPerEndpoint: 2, connectTimeoutMs: 10_000, operationTimeoutMs: 30_000,
  retryReads: true, retryWrites: true, maxRetries: 1,
  discoverTopology: true,                             // also use the nodes the cluster announces (default)
  applicationName: 'orders-service',
});
```
- Connection-string grammar, option names, defaults and validation are those of `drivers/conformance/connstring.yaml` (DEC-014), checked case by case. `rustegon+srv://` is refused (deferred, PD-069).
- **TLS (ADR-034).** TLS is **off by default** (plain text is the single-node server default). Without an explicit `tls`, any of `tlsCaFile`, `tlsServerName`, `tlsCertificateFile`/`tlsKeyFile` or `authMechanism=X509` turns it on; `tls=false` together with any of them is an `InvalidSettingsError`. With TLS on and no `tlsCaFile`, Node's default CA store verifies the server; `tlsServerName` overrides the expected name.
- Credentials: SCRAM-SHA-256 (`user` + `password`, gs2 header `n,,`, PD-074; SASLprep RFC 4013), API key (`apiKey`, `authMechanism=APIKEY`), X.509 client certificate (`tlsCertificateFile` + `tlsKeyFile`, `authMechanism=X509`). A user without a password is refused before any I/O. Secrets never appear in `util.inspect`, `JSON.stringify`, error messages or logs (`toJSON` redacts them).
- Login is single-flight per client (concurrent first calls share one `AuthService.Authenticate`); the session token is refreshed 30 s before it expires and once on RGN-4005 (retry.yaml R5). `allowPasswordChangeOnly` + `client.changePassword()` handle `must_change_password` (PD-076).
- **Pool**: `connectionsPerEndpoint` gRPC channels per node, each with its own subchannel pool (grpc-js would otherwise share one connection); choice = power-of-two-choices on in-flight calls, a retry avoids the channel that failed. Keepalive 30 s; reconnect backoff capped at 5 s (PD-119); `connectTimeoutMs` bounds the wait for a ready channel (TLS handshake included), a channel in transient failure fails the call fast with `UnavailableError` (RGN-3002). Several nodes (retry.yaml R9, DEC-066): a node that cannot be reached is left aside for 5–60 s and its calls go on elsewhere at once; a transaction and a cursor stay on the node that opened them; a write whose answer was lost is retried on its own node only, and fails with its first error when that node is gone. "Cannot be reached" means that no connection was ready within `connectTimeoutMs` (with several nodes, nor within the operation's deadline: RGN-5006) or that grpc-js had none to put the call on (its own `No connection established` / `Name resolution failed` statuses); any other failure counts as sent. The nodes the cluster announces are used as well unless `discoverTopology: false` (R10, DEC-067); one that leaves keeps its channels for the transactions and cursors it holds (grpc-js closes idle ones after 30 min, `close()` all of them).
- Creating a client does no I/O; `RustegonClient.connect()` / `client.connect()` log in eagerly. `close()` / `await using` release the channels.

## 4. API surface
Asynchronous only (Promises, `AsyncIterable`), as .NET; cancellation through `AbortSignal` (`signal` in every options object); one deadline per operation including its retries (`timeoutMs`, default `operationTimeoutMs`, retry.yaml R8).
```ts
const db = client.db('shop');
const orders = db.collection('orders');                       // RDocument, or a model codec (§5)

await orders.insertOne({ _id: 42n, status: 'paid', total: Decimal128.parse('120.50') });
const o = await orders.findById(42n);
for await (const x of orders.find(Filter.and(Filter.eq('status', 'paid'), Filter.gte('total', Decimal128.parse('100'))))
                             .sort(Sort.descending('createdAt')).limit(50)) { … }
await orders.updateOne(Filter.id(42n), Update.combine(Update.set('status', 'shipped'), Update.inc('version', 1n)), { ifRev: rev });
const rows = await db.query('FROM orders WHERE status = $s', { s: 'paid' }).toArray();
await orders.bulkWrite([BulkOperation.insert(doc), BulkOperation.update(7n, Update.inc('n', 1n))], { ordered: false });
await db.createCollection('orders', { validator: { jsonSchema } });
await orders.createIndex('by_status', IndexKeys.ascending('status'), { unique: false });   // waits until ready
```
- R1 operations = `drivers/conformance/model.yaml` `r1`: `Client` (ping, getServerInfo, db, listDatabaseNames, createDatabase, dropDatabase, startSession, beginTransaction, withTransaction, changePassword, close), `Database` (collection, query, createCollection, dropCollection, listCollectionNames), `Collection` (insertOne/Many, findById, find, updateOne/Many, replaceOne with `upsert`, deleteOne/Many, bulkWrite, createIndex, dropIndex, listIndexes), `Cursor` (next, toArray, close, `for await`), `Transaction`, `ClientSession`; change streams and subscriptions (`watch`, `createSubscription`, `deleteSubscription`, `listSubscriptions`, `consume`): §10.
- Builders produce the structured AST pinned by `drivers/conformance/ast/*.json` (PD-070) with values as numbered parameters; empty or invalid builders, `ifRev` with a statement write, and other misuse fail with `InvalidArgumentError` before any I/O. `find()` returns a lazy `FindQuery` (`sort`, `limit`, `skip`, `project`, `batchSize`, `cursor()`, `toArray()`, `first()`, `for await`); leaving a `for await` early closes the server cursor.
- **Counters and revisions (PD-323, FR-CNT-001, FR-REV-002).** `collection.counters(id)` returns a `DocumentCounters` handle (no I/O) with `increment(name, delta = 1n)` (`bigint` or safe-integer `number`), `get(names?)` → `CounterValue[]` (`{ name, value: bigint | null }`, request order; without names every counter in name order; `null` = never incremented) and `delete(name)`; on the collection `listRevisions(id, { limit })` (newest first), `getRevision(id, rev)` (`null` when none), `revert(id, rev)` → `RevertResult<T>` (`{ document, inserted }`) and `listDeletedRevisions()`. Each is one `DocumentService` call (`Counters`, `ListRevisions`, `GetRevision`, `Revert`, `ListDeletedRevisions`) carrying the `txn_id` of a transaction-bound collection; documents decode with the collection's model like `findById`. Reads (`get`, listings, `getRevision`) retry as reads, `increment`/`delete`/`revert` as writes (one `rgn-request-id`). The counter/revision RGQL statements go through `db.query`. No client-side `features` gate.
- Bulk writes by `_id` only; `BulkWriteOptions` has `ordered`, `atomic?: 'auto' | 'atomic' | 'non_atomic'` (type `AtomicMode`) and `chunkSize?` (positive integer) (transactions.md §6, FR-BLK-001, PD-071: `Auto`, the default, leaves `BulkWriteRequest.atomic` unset = AUTO; the chunk size is sent only when set, server default 1000).
- **Bulk import fast path (FR-BLK-002, PD-328)**: `collection.importDocuments(documents: Iterable<T> | AsyncIterable<T>, options?: ImportOptions): Promise<ImportResult>` streams the documents (encoded to RDoc v1 by the collection's codec, no client-side `_id`) to `ImportService.Import`: one header, then `ImportBatch` messages. `ImportOptions` (with `signal`, `timeoutMs`, `session`): `target?: ImportTarget` (`'create'` default, the collection must not exist and is created plain; `'replace_empty'`, an existing empty collection created beforehand with its indexes and validator), `generateIds` (default true: the server gives documents without `_id` an ObjectId, else RGN-1001), `skipValidation` (default false), `batchBytes` (RDoc bytes per batch, default 1048576, 1…4194304, else `InvalidArgumentError` before any RPC; a batch is closed before a document that would push it over, a larger document goes alone). `ImportResult` = `{ documents: number, bytes: number, visibleAt: HlcTimestamp { wallNanos: bigint, logical: number } }`. Nothing is visible until the end, then all at `visibleAt`; any error leaves nothing (non-empty target RGN-1031 `details.reason = 'not_empty'`, duplicate `_id`/unique key RGN-1005, cluster mode RGN-2009). Never retried (the input is consumed); `timeoutMs` covers the whole stream, so a long import needs a longer one. Not transactional.

## 5. Transactions
```ts
const balance = await client.withTransaction(async (txn) => {
  const accounts = txn.collection('accounts');            // in txn.db() / the default database
  await accounts.updateOne(Filter.id('a1'), Update.inc('balance', -10n));
  await accounts.updateOne(Filter.id('a2'), Update.inc('balance', 10n));
  return (await accounts.findById('a2'))?.balance;
}, { isolation: 'serializable', maxRetryTimeMs: 120_000 });

await using txn = await client.beginTransaction();         // dispose rolls back unless committed
…; await txn.commit();
```
- `withTransaction` (transactions.md §5, retry.yaml R6): runs the callback, commits, and re-runs the whole callback on a retryable error until `maxRetryTimeMs` (default 120 s), with the driver backoff; an exception of the callback itself rolls back and propagates unchanged.
- **RGN-2006** (`CommitOutcomeUnknownError`, also raised for a commit reply lost after it was sent, PD-122) is never retried blindly: the driver polls `TransactionService.Status` (`txn.resolve()`); COMMITTED returns the callback's result (the callback ran once), ABORTED re-runs it, still unknown at the deadline rethrows RGN-2006. A failed `Status` call counts as "still unknown".
- `label` (at most 128 bytes, else RGN-1001) names the transaction in `SHOW TRANSACTIONS` (FR-TXN-010).
- A heartbeat keeps an open transaction alive; operations inside a transaction carry no per-operation consistency (the `Begin` request carries it) and are never retried individually.

## 6. Sessions and consistency
**Levels and aliases (M10a lane WC; consistency.md §2, §4; PD-767, PD-769).** Besides `'linearizable'`, `'bounded_staleness'` and `'follower'`, the read consistency has `'session'` (reads at least the session's causality token: read-your-writes, monotonic reads) and `'snapshot'` (one consistent snapshot at the session's token, or now without a session). The Cassandra aliases `'one'`, `'local_one'`, `'quorum'`, `'local_quorum'`, `'each_quorum'`, `'all'`, `'serial'`, `'local_serial'` are accepted wherever a level is (settings, connection string `readConsistency=`, per operation): `'one'`/`'local_one'` read like `'follower'`, the others like `'linearizable'`; as the client-wide level, `'each_quorum'`/`'all'` also make write concern `all` the default when none is given. A session keeps the **largest** causality token it saw (a token never goes back). Tested by the driver's unit tests of the mapping; the server side of every level and alias by the server's tests (consistency.md §8).

`client.startSession({ causalConsistency: true })` echoes the last `rgn-causality-token` trailer on later calls that pass `{ session }` (R1 pass-through, PD-069). Per-operation overrides: `readConsistency` + `maxStalenessMs` (separate, PD-095), `writeConcern`, `timeoutMs`.

## 7. Serialization and object mapping
- **Value model (PD-160)**: `null`, `boolean`, `string`, `bigint` = int64, `number` = float64 (always; `1` is float64 1.0, `1n` is int64), `Date` = datetime (ms; out-of-range values as `RDateTime`), `Float32Array` = vector_f32, arrays, plain objects = documents; classes `ObjectId`, `Uuid`, `Binary`, `Decimal128` (BID, 34 digits), `Timestamp`, `Counter`, `MinKey`/`MaxKey`. Decoding returns exactly these forms, so decode → encode is byte-identical with `rustegon-doc` (RDoc v1, xxh3 index, canonical flag). `toExtJson` / `parseExtJson` give canonical and extended JSON.
- Field order is insertion order, **except** that JavaScript enumerates integer-like keys (`"1"`, `"42"`) first: a document whose fields are named like integers is re-ordered (DIVERGENCES §3). `undefined` fields are skipped; `__proto__` is decoded as an own field, never as the prototype.
- **Mapping (PD-162)**: no decorators and no reflection. A model is declared once with typed field builders and gives both the codec and the TypeScript type: `const Order = model({ id: t.string().nullable(), total: t.decimal(), … }); type Order = Infer<typeof Order>; db.collection('orders', Order)`. Members: `.field('name')`, `.id()` (else a member `id` is `_id`, written first, omitted when null), `.rev()` (`_rev`, read only), `.counter()` (read only), `t.vector(dims)`, `t.geoPoint()` (GeoJSON point), enums by name; `union('_type', { … })` for polymorphism (discriminator after `_id`). Read rules of `drivers/conformance/mapping/vectors.yaml` (PD-108…PD-113): unknown and system fields ignored, absent nullable → null, absent number/boolean → zero, every refused input an `RDocError` (1001) naming the field. A hand-written `DocumentCodec<T>` is accepted too.

## 8. Errors and retries
- `RustegonError` (`code`, `errorName`, `retryable`, `committed`, `details`, `traceId`, `cause`) → `RustegonClientError` (→ `RDocError`, `QuerySyntaxError`), `DuplicateKeyError`, `DocumentValidationError`, `TransactionConflictError`, `TransactionAbortedError`, `CommitOutcomeUnknownError` (`resolve()`), `AuthenticationError` (→ `PasswordChangeRequiredError`), `AuthorizationError`, `UnavailableError`, `RateLimitedError`, `RustegonTimeoutError`, `RustegonServerError`. Argument and state misuse before any I/O: `InvalidArgumentError` (a `TypeError`; `InvalidSettingsError` for settings) and `InvalidStateError` (closed client, cursor or transaction). Names follow the .NET/Java classes with `Exception` → `Error` (JavaScript convention).
- The code → class table is derived from `drivers/conformance/generated/errors.json` into `src/errors/codes.generated.ts` (`npm run generate:errors`; a unit test fails when it is stale), the hierarchy and transport fallbacks are those of `errors-map.yaml` (PD-075). `ErrorDetail` is read from `grpc-status-details-bin`; a corrupt trailer falls back to the gRPC status.
- Retry rules R1–R10 of `drivers/conformance/retry.yaml`: an operation is retried only when `ErrorDetail.retryable` is true and its class allows it (reads with `retryReads`, idempotent writes with `retryWrites` and the same `rgn-request-id`, never inside a transaction), at most `maxRetries` (default 1, 0…10), full-jitter backoff 10 ms base, ×2, 1 s cap, the `retryAfterMs` of a `RateLimitedError` honoured, never past the operation's deadline; a stream is never retried after its first message. Which node a retry goes to: §3.

## 9. Observability
Every call carries a UUIDv7 `rgn-request-id` and `grpc-timeout`; the login sends the client info (driver `rustegon-node`, its version, `applicationName`). Errors carry the server `traceId`. Logging hooks, OpenTelemetry spans and metrics are deferred (as .NET/Java packages `.OpenTelemetry` / `-otel`, PD-069).

## 10. Change streams
Client API of `ChangeStreamService` (PD-356; semantics in [data-model.md §9](data-model.md); FR-CDC-001, FR-CDC-005). Behaviour identical to the other drivers (rust-driver.md §10).
- `collection.watch(options?)`, `db.watch(options?)`, `client.watch(options?)` (cluster) → `Promise<ChangeStream>`. `WatchOptions { filter?, fullDocument?, fullDocumentBeforeChange?, resumeAfter?: Uint8Array, resolvedIntervalMs? }`; `filter` is RGQL text over the event document. The promise resolves once the server accepted the stream, so its errors (RGN-1030, 1010, 1001, 1032, 4002) surface there and a later write is delivered; opening is retried like a read; the stream carries the usual headers and no deadline. On a transaction handle `watch` rejects with `InvalidArgumentError` before any I/O. `next()` waits and resolves to `null` when the server ends the stream; resolved checkpoints are not surfaced and only advance `resumeToken` (the token of the last event returned, or of a later checkpoint; before that `resumeAfter`, else empty); `close()` (also `await using`) cancels the call, is idempotent and makes a waiting and every later `next()` reject with `InvalidStateError`. One reader at a time. **No automatic resume**: after an error, also RGN-3001/3002, open a new stream with `resumeAfter` = the last `resumeToken`.
- `ChangeEvent { operation, database, collection, id, commitTimestamp: HlcTimestamp, updatedFields?, removedFields, fullDocument?, fullDocumentBeforeChange?, reason, resumeToken: Uint8Array }` (documents as `RDocument`).
- Subscriptions on the client: `createSubscription(name, SubscriptionOptions { database?, collection?, filter?, fullDocument?, fullDocumentBeforeChange?, concurrentPartitions?, ackTimeoutMs?, batchMax?, startAfter? })` → `SubscriptionInfo { name, database?, collection?, filter?, fullDocument, fullDocumentBeforeChange, concurrent, partitions, ackTimeoutMs, batchMax, frontiers, createdAtMs }` (never retried alone; `concurrentPartitions` set = `concurrent` mode, 0 = the server's default, absent = `single`), `deleteSubscription(name)` → `boolean` (never retried alone), `listSubscriptions()` (retried like a read), `consume(name)` → `SubscriptionConsumer` (resolves once the server accepted the worker; never retried alone; no deadline; RGN-1030 for an unknown name). `next()` → `ChangeBatch { id: bigint, events }` or `null`, `ack(batch)`; `close()` is idempotent, ends the request stream and waits at most 5 s for the server to end the call, so the acknowledgements sent before are applied, then releases the call; afterwards `next()` and `ack()` reject with `InvalidStateError`.

## 11. Testing (TC-DRV-NODE-001…041)
`node:test` with the TypeScript sources run directly; `npm run lint` (typescript-eslint strict, floating promises are errors), `npm run typecheck`, `npm test` (unit), `npm run conformance`, `npm run test:integration`. Id ranges as dotnet-driver.md §11:

| Range | Area |
|---|---|
| TC-DRV-NODE-001…010 | Foundation: RDoc codec (`codec/*.yaml` vectors, xxh3, property round trips, malformed input, extended JSON, Decimal128/ObjectId), generated error table + `checkErrorMapping`, SCRAM-SHA-256 + SASLprep, connection strings (`connstring.yaml`, ADR-034), login and transport against `rustegond`, plain-text default (ADR-034) |
| TC-DRV-NODE-011…020 | Client API: AST vectors, CRUD/cursors/RGQL against `rustegond`, retry scenarios of `retry.yaml` on the in-process fake gRPC server (PD-073; includes the RGN-2006 `withTransaction` resolution), SCRAM vectors, conformance runner (TC-DRV-CONF-*, one case per test id) |
| TC-DRV-NODE-013…015, 017 | Bulk import fast path (FR-BLK-002, PD-328): 013 `create` of 250 documents in several batches with server-generated ids, 014 `replace_empty` keeps the unique index and a non-empty target is refused with RGN-1031 `not_empty`, 015 a duplicate `_id` fails with RGN-1005 and leaves no collection (all against `rustegond`); 017 `batchBytes` 0 / 4194305 refused before any RPC (unit) |
| TC-DRV-NODE-021…025 | Object mapping: models, id/rev/counter rules, cross-driver `mapping/vectors.yaml`, polymorphism, round trips |
| TC-DRV-NODE-026…030 | Packaging and robustness: 027 the reported driver version equals `package.json`; package validation, stress, reconnect and the compatibility matrix are deferred to the release that ships the driver |
| TC-DRV-NODE-031…035 | Counters and revisions (PD-323): request shapes, retry classes and transaction ids on the fake server (031…033), counters and revisions against `rustegond` (034, 035); the shared `counters/` and `revisions/` categories run in TC-DRV-NODE-020 |
| TC-DRV-NODE-036 | Change streams and subscriptions (FR-CDC-001, FR-CDC-005, PD-356) against `rustegond`, beyond the shared `changes/` category (TC-DRV-CONF-CHANGES-001…007, run in TC-DRV-NODE-020): an event's database, commit timestamp and resume token, the stream's token following it, `close()` ending a waiting `next()`, `watch` refused on a transaction handle, the stored definition of a subscription, the batch id kept by a redelivery, a closed consumer |
| TC-DRV-NODE-037…041 | Several nodes (FR-DRV-005, DEC-066, DEC-067) on the fake server, beyond the `nodes` scenarios of `retry.yaml` (016): 037 ejection 5 s doubling to 60 s, 038 a lost write whose node is gone surfaces the first error and a lost commit is resolved by another node (connection dropped by FIN and by RST), 039 announced nodes come and go while the endpoints of the settings stay, 040 discovery neither fails nor holds the call, 041 `connect()` and concurrent first calls get past unreachable nodes |

Integration and conformance tests start a single `rustegond` from `RUSTEGON_BIN_DIR` (PD-072); without binaries they are skipped with the reason, under `CI=true` that is an error. The conformance runner writes `conformance-results.json` (conformance README §6; `RUSTEGON_CONFORMANCE_RESULTS` or `drivers/node/build/`).

## 12. Acceptance
AC-DRV-004 (FR-DRV-004): every conformance test passes and `crates/rustegon-common/tests/driver_results.rs` finds the Node results identical to the .NET and Java ones; lint and typecheck clean; public API documented with TSDoc.
