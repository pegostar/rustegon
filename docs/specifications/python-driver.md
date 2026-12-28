# Python Driver Specification (`rustegon`)

> Status: **Provisional** (DEC-014, lane PY; PD-170…PD-176). Implements the Driver Conceptual Model of [dotnet-driver.md §1](dotnet-driver.md#1-driver-conceptual-model-shared-with-java) and passes the shared conformance suite (`drivers/conformance/`) with results identical to the .NET and Java drivers (AC-DRV-003). Cross-driver rules: [java-driver.md §11](java-driver.md#11-cross-driver-consistency-rules-both-drivers); divergences: `drivers/DIVERGENCES.md` §7.

## 1. Driver Conceptual Model (Python column)
| Concept | Python (asyncio, primary) | Python (blocking facade, PD-170) |
|---|---|---|
| Client (concurrency-safe, long-lived, owns the channels) | `AsyncRustegonClient` | `RustegonClient` |
| Settings | `ClientSettings` (frozen dataclass) / `ClientSettings.from_connection_string` | same |
| Credentials | `Credential.scram(user, password)`, `.api_key(key)`, `.x509(cert, key)` | same |
| Database handle | `AsyncDatabase` | `Database` |
| Collection handle (typed) | `AsyncCollection[T]` (`dict` or a dataclass) | `Collection[T]` |
| Session (causal consistency) | `ClientSession` | same |
| Transaction | `AsyncTransaction` + `with_transaction` | `Transaction` + `with_transaction` |
| Builders / RGQL | `Filter`, `Update`/`Updates`, `Sort`, `Projection`, `IndexKey`, `BulkOperation`; `db.query(rgql, params)` | same |
| Cursor | `AsyncCursor[T]` (`async for`, `async with`) | `Cursor[T]` (`for`, `with`) |
| Change stream (§10) | `AsyncChangeStream`, `AsyncSubscriptionConsumer` (`async with`) | `ChangeStream`, `SubscriptionConsumer` (`with`) |
| Errors | `RustegonException` hierarchy (`rustegon.errors`) | same |
| Codec | `rustegon.rdoc` (RDoc v1), `rustegon.extjson` (extended JSON), `rustegon.mapping` | same |

Names follow PEP 8 (`find_by_id` ↔ `FindByIdAsync` ↔ `findById`); the operation ids are those of `drivers/conformance/model.yaml`.

## 2. Packaging and compatibility
- Distribution `rustegon` on PyPI (version 0.1.0, aligned with the .NET, Java and Node.js drivers; published by the owner 2026-11-16), import package `rustegon`, `py.typed`, built with `hatchling`. Pure Python: no compiled extension.
- `requires-python >= 3.11`; tested on CPython 3.14 (the version of the local gate, PD-175). Runtime dependencies: `grpcio` (`>=1.85.1,<2`), `protobuf` (`>=7.36.2,<8`), `xxhash` (`>=3.4,<5`, the field-name hash of RDoc). Development tools are the `dev` dependency group of `pyproject.toml` (exact pins).
- Generated sources are checked in (PD-171): `src/rustegon/_pb/` (messages, gRPC stubs and `.pyi` stubs from `proto/rustegon/v1`, imports moved into the private package) and `src/rustegon/_error_table.py` (from `drivers/conformance/generated/errors.json`, PD-075). `scripts/generate.py` writes them; `--check` (run by TC-DRV-PY-010) fails when they are stale.
- Semantic versioning; driver major = protocol major (`rustegon.__version__`).

## 3. Connection and configuration
```python
from rustegon import AsyncRustegonClient, ClientSettings, Credential, ReadConsistency, WriteConcern

client = AsyncRustegonClient(ClientSettings(
    hosts=[("node1.example.com", 7700)],
    credential=Credential.scram("app_user", password),      # or .x509(cert, key) / .api_key(key)
    tls_ca_file="/etc/rustegon/ca.crt",                      # any TLS option turns TLS on (ADR-034)
    database="shop",
    read_consistency=ReadConsistency.LINEARIZABLE,
    write_concern=WriteConcern.MAJORITY,
    connections_per_endpoint=2,
    connect_timeout=10.0, operation_timeout=30.0,           # seconds
    retry_reads=True, retry_writes=True, max_retries=1,
    discover_topology=True,                                 # use the nodes the cluster announces, not only hosts
    application_name="orders-service",
))
# or, DEC-014: host, port, user, password, database
client = AsyncRustegonClient("rustegon://app_user:secret@db1:7700/shop")
```
- Connection string grammar and validation: `drivers/conformance/connstring.yaml` (same keys as .NET and Java, case-insensitive option names, percent-decoding, IPv6 literals, `apiKey`/`authMechanism=APIKEY`). Invalid strings raise `ValueError` before any I/O and never quote the password; `repr` of settings and credentials hides secrets.
- **TLS (ADR-034):** plain text by default (`tls=False`); any of `tlsCaFile`, `tlsServerName`, `tlsCertificateFile`/`tlsKeyFile` or `authMechanism=X509` without an explicit `tls` turns TLS on; `tls=false` together with a TLS option or X509 is an error. The same rule applies to `ClientSettings` fields.
- Channels: `connections_per_endpoint` gRPC channels per endpoint, power of two choices on the calls in flight, keepalive 30 s, 64 MiB message limit; a channel not ready within `connect_timeout` fails with RGN-3002 (PD-081).
- Several endpoints (retry.yaml R9, DEC-066): a node that cannot be reached is left aside for 5–60 s and its calls, logins included, go on elsewhere at once (a refused connection ends the wait; with a single node the driver keeps trying for `connect_timeout`); a transaction and a cursor stay on the node that opened them; `Status` and the polling of an index build go there first, elsewhere when it cannot be reached; a write whose answer was lost is retried on its own node only, and fails with its first error when that node is gone. "Cannot be reached" means that the channel never became ready, or that gRPC itself reports that the call found no connection; every other transport failure counts as sent.
- Topology discovery (retry.yaml R10, DEC-067): the nodes the cluster announces are used as well unless `discover_topology=False` (connection string `discoverTopology=false`). DNS SRV is deferred.
- No I/O in the constructor; the first operation connects and logs in. An `AsyncRustegonClient` is bound to the event loop that first uses it.

## 4. API surface
```python
db = client.get_database("shop")
orders = db.get_collection("orders")                 # dict documents; get_collection("orders", Order) maps a dataclass

await orders.insert_one({"_id": 42, "status": "paid", "total": Decimal("120.00")})
o = await orders.find_by_id(42)
async for x in orders.find(Filter.eq("status", "paid") & Filter.gte("total", Decimal(100))) \
                     .sort(Sort.desc("createdAt")).limit(50):
    ...
r = await orders.update_one(Filter.id(42), Updates.set("status", "shipped").inc("version", 1), if_rev=o["_rev"])

cursor = await db.query("FROM orders WHERE status = $s |> GROUP BY day AGG revenue = sum(total)", {"s": "paid"})
rows = await cursor.to_list()

bulk = await orders.bulk_write([BulkOperation.insert(doc), BulkOperation.delete(7)], ordered=False)
```
Every I/O method of the asyncio API is a coroutine; cursors are async iterators and async context managers (`close()` sends `KillCursor`). The blocking facade (`RustegonClient`, PD-170) has the same methods without `await`: each client runs the asyncio core on a private event loop in a daemon thread, so it needs no running loop and is thread-safe.

**R1 scope (PD-069).** As for .NET and Java (operation list `drivers/conformance/model.yaml`): databases, collections and indexes (`create_index` waits until the index is ready), CRUD by id and by filter, `find` with sort/limit/skip/projection/batch size, cursors, RGQL with parameters, bulk writes by id (`bulk_write(ops, *, ordered=True, atomic=AtomicMode.AUTO, chunk_size=None)`, `AtomicMode.AUTO | ATOMIC | NON_ATOMIC`, transactions.md §6, FR-BLK-001, PD-071: `Auto`, the default, leaves `BulkWriteRequest.atomic` unset = AUTO; the chunk size is sent only when set, server default 1000), sessions as causality-token pass-through, interactive transactions and `with_transaction`, `change_password` (PD-076). Builders produce the structured AST pinned by `drivers/conformance/ast/*.json` (PD-070), never RGQL text; filters combine with `&`, `|`, `~` or `Filter.and_/or_/not_`.

**Bulk import fast path (FR-BLK-002, PD-328).** `await coll.import_documents(documents, *, target=ImportTarget.CREATE, generate_ids=True, skip_validation=False, batch_bytes=1048576) -> ImportResult` streams an iterable or async iterable of documents (encoded to RDoc v1 by the collection's codec, as `insert_many`) to the client-streaming `ImportService.Import`: one `ImportHeader`, then `ImportBatch` messages of at most `batch_bytes` RDoc bytes (1…4194304, else `ValueError` before any RPC; a batch is closed before a document that would push it over, a larger single document goes alone). `ImportTarget.CREATE` (default, no `spec`: a plain collection that must not exist) or `REPLACE_EMPTY` (an existing empty collection, keeping its options, indexes and validator; else RGN-1031 `details["reason"] == "not_empty"`); `generate_ids` lets the server give documents without `_id` an ObjectId (no client-side ids); `skip_validation` needs `restore` on `cluster`. `ImportResult(documents, bytes, visible_at: HlcTimestamp(wall_nanos, logical))`: nothing is visible before `visible_at`, and any error (RGN-1005 duplicate id or unique key, RGN-1001, RGN-2009 `reason=cluster_mode`) leaves nothing. Never retried (the input is consumed; RGN-4005 is not resent either): re-run it. The handle's timeout covers the whole stream, so long imports need `with_options(timeout=…)`; not allowed on a transaction handle. The blocking facade has `Collection.import_documents` (iterables, consumed lazily on the client's thread). No `NON_ATOMIC` fallback.
**Counters and revisions (PD-323, FR-CNT-001, FR-REV-002).** `collection.counters(id)` returns an `AsyncDocumentCounters` handle (`DocumentCounters` in the blocking facade; no I/O) with `increment(name, delta=1)`, `get(names=None)` → `list[CounterValue]` (`name`, `value: int | None`; request order, every counter in name order without names, `None` = never incremented) and `delete(name)`; on the collection `list_revisions(id, limit=None)` (newest first), `get_revision(id, rev)` (`None` when none), `revert(id, rev)` → `RevertResult` (`document`, `inserted`) and `list_deleted_revisions()`. Each is one `DocumentService` call carrying the `txn_id` of a transaction-bound collection; documents decode with the collection's `document_class` like `find_by_id`. `get`, the listings and `get_revision` retry as reads, `increment`/`delete`/`revert` as writes. The counter/revision RGQL statements go through `query`. No client-side `features` gate.

**Levels and aliases (M10a lane WC; consistency.md §2, §4; PD-767, PD-769).** Besides `ReadConsistency.LINEARIZABLE`, `BOUNDED_STALENESS` and `FOLLOWER`, the read consistency has `SESSION` (reads at least the session's causality token: read-your-writes, monotonic reads) and `SNAPSHOT` (one consistent snapshot at the session's token, or now without a session). The Cassandra aliases `ONE`, `LOCAL_ONE`, `QUORUM`, `LOCAL_QUORUM`, `EACH_QUORUM`, `ALL`, `SERIAL`, `LOCAL_SERIAL` are accepted wherever a level is (settings, connection string `readConsistency=`, per operation): `ONE`/`LOCAL_ONE` read like `FOLLOWER`, the others like `ReadConsistency.LINEARIZABLE`; as the client-wide level, `EACH_QUORUM`/`ALL` also make write concern `all` the default when none is given. A session keeps the **largest** causality token it saw (a token never goes back). Tested by the driver's unit tests of the mapping; the server side of every level and alias by the server's tests (consistency.md §8).

**Per-handle options (PD-172).** `with_options(session=, timeout=, read_consistency=, max_staleness=, write_concern=)` on a database or collection returns a handle whose operations use those overrides (one deadline per operation, retries included).

## 5. Transactions
```python
async def transfer(txn: AsyncTransaction) -> int:
    accounts = txn.get_collection("bank.accounts")          # "db.coll" or "coll" (default database)
    a = await accounts.find_by_id("a1")
    await accounts.update_one(Filter.id("a1"), Updates.inc("balance", -10))
    await accounts.update_one(Filter.id("a2"), Updates.inc("balance", 10))
    return a["balance"] - 10

new_balance = await client.with_transaction(transfer, TransactionOptions(isolation=IsolationLevel.SERIALIZABLE, max_retry_time=120))

async with await client.begin_transaction() as tx:          # manual mode: exit rolls back if not committed
    ...
    await tx.commit()
```
Semantics: [transactions.md §5](transactions.md) and `retry.yaml` R6: retryable errors of the callback or the commit roll back (best effort), back off and re-run until `max_retry_time`; RGN-2006 is resolved with `TransactionService.Status` (COMMITTED → success, ABORTED → re-run, otherwise poll until the deadline, then `CommitOutcomeUnknownException`); a commit that was sent and fails in transport without `ErrorDetail` counts as RGN-2006 (PD-122); exceptions raised by the callback roll back and propagate. In manual mode `CommitOutcomeUnknownException.resolve()` and `tx.resolve()` ask `Status`. `TransactionOptions(label=…)` names the transaction in `SHOW TRANSACTIONS` (at most 128 bytes, FR-TXN-010). While open, a transaction sends `Heartbeat` every `heartbeat_interval_ms`. The blocking `with_transaction` runs the callback in a worker thread.

## 6. Sessions and consistency
`client.start_session(causal_consistency=True)` returns a `ClientSession` (context manager); `collection.with_options(session=s)` sends the last `rgn-causality-token` seen and records the newer ones (R1 pass-through, no server-side session, DIVERGENCES.md §1). Read consistency, `max_staleness` and write concern come from the settings or a `with_options` override; they are not sent inside transactions.

## 7. Serialization and object mapping
- `rustegon.rdoc`: byte-exact RDoc v1 encoder/decoder (data-model.md §4), checked against `drivers/conformance/codec/*.yaml`; `rustegon.extjson`: canonical and extended JSON.
- Type mapping: `None` null, `bool`, `int` int64 (out of range → RGN-1001), `float` float64, `decimal.Decimal` decimal128, `str`, `bytes` binary (subtype 0; `Binary` for others), timezone-aware `datetime` (naive refused; ms precision, rounded down) or `DatetimeMs` beyond the `datetime` range, `uuid.UUID`, `ObjectId`, `Timestamp`, `Vector` (vector_f32), `MinKey`/`MaxKey`, `list`/`tuple` array, `dict` object (insertion order is the field order); `Counter` is decode-only.
- Dataclass mapping (PD-174, `mapping/vectors.yaml`): markers in `typing.Annotated` — `RgnId()`, `RgnField("name")`, `RgnIgnore()`, `RgnRev()`, `RgnCounter()`, `RgnVector(n)`, `RgnGeoPoint()`; `@discriminator("…")` on subclasses of a polymorphic root (field `_type`). Rules as PD-108/PD-111/PD-112: id first and omitted when `None`, then the discriminator, then members in declaration order; unknown and system fields ignored on read; absent fields give `None`/0/0.0/`False` or the member default; null into a non-optional number is an error; enums by member name. Python has no `int32`/`float32` members (DIVERGENCES.md §8). Mapping errors raise `ValueError` naming the field.

## 8. Errors and retries
- `RustegonException` (`code`, `name`, `retryable`, `committed`, `details`, `trace_id`, `retry_after_ms`) → `RustegonClientException` (→ `QuerySyntaxException`, `RDocError`), `DuplicateKeyException`, `DocumentValidationException`, `TransactionConflictException`, `TransactionAbortedException`, `CommitOutcomeUnknownException`, `AuthenticationException` (→ `PasswordChangeRequiredException`, PD-076), `AuthorizationException`, `UnavailableException`, `RateLimitedException`, `RustegonTimeoutException` (named as in Java: `TimeoutError` is a Python built-in), `RustegonServerException`. The class is chosen by code from the generated table (`errors-map.yaml`, PD-075); unknown codes give `RustegonException`; failures without `ErrorDetail` use the transport fallbacks.
- Argument errors before I/O raise `ValueError`/`TypeError` (`RDocError` is both a `RustegonClientException` and a `ValueError`); using a closed client, session, cursor or transaction raises `RuntimeError` (the `Argument` and `InvalidState` class ids of the suite).
- Retries: `retry.yaml` R1–R10 (which node serves a call and a retry: §3), identical to .NET and Java — retried only when `ErrorDetail.retryable` (or the transport fallback) says so, at most `max_retries` (default 1), full-jitter backoff 10 ms ×2 capped at 1 s and at least `retry_after_ms`; reads when `retry_reads`, writes when `retry_writes` with the same `rgn-request-id` on every attempt, never inside a transaction; GetMore, a stream that delivered a batch, DDL and transaction control are never retried alone; the caller's deadline is RGN-5006 and never retried; RGN-4005 on a SCRAM/X.509 session re-authenticates once outside the budget; one deadline covers all attempts.

## 9. Observability
Standard `logging` under the logger `rustegon` (debug level: retries, re-authentication, transaction attempts; never secrets or tokens). The gRPC user agent is `rustegon-python/<version> (<application_name>)`. OpenTelemetry spans and metrics are deferred (DIVERGENCES.md §8).

## 10. Change streams
Client API of `ChangeStreamService` (PD-356; semantics in [data-model.md §9](data-model.md); FR-CDC-001, FR-CDC-005), on the asyncio API and, method for method, on the blocking facade. Behaviour identical to the other drivers (rust-driver.md §10).
- `collection.watch(options=None)`, `database.watch(...)`, `client.watch(...)` (cluster) → `AsyncChangeStream` / `ChangeStream`. `WatchOptions(filter, full_document, full_document_before_change, resume_after: bytes, resolved_interval: seconds)` (frozen dataclass); `filter` is RGQL text over the event document. The call returns once the server accepted the stream, so its errors (RGN-1030, 1010, 1001, 1032, 4002) surface there and a later write is delivered; opening is retried like a read; the stream carries the usual metadata and no deadline. On a transaction handle `watch` raises `ValueError` before any I/O. `next()` waits and returns `None` when the server ends the stream; resolved checkpoints are not surfaced and only advance `resume_token` (the token of the last event returned, or of a later checkpoint; before that `resume_after`, else `b""`); `close()` (also `async with` / `with`) cancels the call, is idempotent and makes a waiting and every later `next()` raise `RuntimeError`. Cancelling a waiting `next()` (`asyncio.wait_for`, task cancellation) keeps the stream and loses no event; on the facade a blocked `next()` is ended by `close()` from another thread. One reader at a time. **No automatic resume**: after an error, also RGN-3001/3002, open a new stream with `resume_after` = the last `resume_token`.
- `ChangeEvent(operation, database, collection, id, commit_timestamp: HlcTimestamp, updated_fields, removed_fields, full_document, full_document_before_change, reason, resume_token: bytes)` (documents as `dict`, `None` when absent).
- Subscriptions on the client: `create_subscription(name, SubscriptionOptions(database, collection, filter, full_document, full_document_before_change, concurrent_partitions, ack_timeout: seconds, batch_max, start_after))` → `SubscriptionInfo(name, database, collection, filter, full_document, full_document_before_change, concurrent, partitions, ack_timeout, batch_max, frontiers, created_at_ms)` (never retried alone; `concurrent_partitions` set = `concurrent` mode, 0 = the server's default, `None` = `single`), `delete_subscription(name)` → `bool` (never retried alone), `list_subscriptions()` (retried like a read), `consume(name)` → `AsyncSubscriptionConsumer` / `SubscriptionConsumer` (returns once the server accepted the worker; never retried alone; no deadline; RGN-1030 for an unknown name). `next()` → `ChangeBatch(id, events)` or `None`, `ack(batch)`; `close()` is idempotent, ends the request stream and waits at most 5 s for the server to end the call, so the acknowledgements sent before are applied, then releases the call; afterwards `next()` and `ack()` raise `RuntimeError`.
- "Accepted" is the arrival of the response headers. A refused call has none (gRPC Trailers-Only) and its status follows at once; against a server that sends no headers at all the driver waits 250 ms for a status before it treats the call as accepted.

## 11. Testing (TC-DRV-PY-001…041)
pytest + pytest-asyncio; `ruff` (lint and format) and `mypy --strict` clean.

| Range | Area |
|---|---|
| TC-DRV-PY-001…010 | Foundation: RDoc codec and extended JSON against `codec/*.yaml` (001…004), builder → AST vectors (005), error table and hierarchy (006), SCRAM/SASLprep vectors (007), connection strings and the ADR-034 TLS rule (008), plain-text node with the DEC-014 connection string (009), generated sources current (010) |
| TC-DRV-PY-011…020 | Client API through the conformance runner (`tests/test_conformance.py`: CRUD 011, find and cursors 012, RGQL 013, bulk 014, schema 015, transactions 016, auth 018, client and errors 020 with r1 coverage), retry policy on the fake server (017, `retry.yaml`; ejection, a lost node and discovery also in `tests/test_retry.py`), blocking facade end to end (019) |
| TC-DRV-PY-021…025 | Object mapping: `mapping/vectors.yaml` round trips, built values and refused inputs (023), mapped dataclasses against the server (025) |
| TC-DRV-PY-026…030 | Robustness: concurrent `with_transaction` conflicts retried without lost updates (026), closed client and cursor (027); reconnect and packaging tests later |
| TC-DRV-PY-031…034 | Bulk import fast path (`tests/test_import.py`, FR-BLK-002, PD-328): `CREATE` of 250 documents over several 2 KiB batches with server-generated ids (031), `REPLACE_EMPTY` keeping a unique index, then RGN-1031 `reason=not_empty` on a non-empty target with nothing changed (032), duplicate `_id` → RGN-1005 and no collection (033), `batch_bytes` 0 and 4194305 refused before any RPC (034) |
| TC-DRV-PY-035…038 | Counters and revisions (PD-323): the shared `counters/` and `revisions/` categories through the conformance runner (035), results, argument checks and retry classes on the fake server (036), counters and revisions against `rustegond` (037, 038) |
| TC-DRV-PY-039…041 | Change streams and subscriptions (FR-CDC-001, FR-CDC-005, PD-356): the shared `changes/` category (TC-DRV-CONF-CHANGES-001…007) through the conformance runner (039); against `rustegond` (`tests/test_changes.py`) an event's database, commit timestamp and resume token, the stream's token following it, a cancelled wait that keeps the stream, `watch` refused on a transaction handle, the stored definition of a subscription, the batch id kept by a redelivery, a closed consumer (040); the blocking facade: a stream per scope, `close()` from another thread ending a blocked `next()`, a batch consumed and acknowledged and not delivered again (041) |

The server fixture (`tests/server.py`, PD-072) starts `rustegond` from `RUSTEGON_BIN_DIR` (TLS node with a client certificate for the suite, plus a plain-text node for TC-DRV-PY-009); without the binaries server tests skip, and fail under `CI=true`. The conformance runner writes `RUSTEGON_CONFORMANCE_RESULTS` (default `drivers/python/build/conformance-results.json`, driver `"python"`).

## 12. Acceptance
AC-DRV-003 for Python: every conformance test passes, every `r1` operation of `model.yaml` is covered, and the observations and outcomes equal those of .NET and Java (`crates/rustegon-common/tests/driver_results.rs` with the Python file in `RGN_DRIVER_RESULTS`; `scripts/ci-local.sh`). Public API documented by docstrings; `ruff` and `mypy --strict` clean.
