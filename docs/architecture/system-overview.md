# System Overview

> Status: **Definitive** unless a section is marked otherwise. Decisions referenced as `ADR-nnn` are recorded in [architecture-decisions.md](architecture-decisions.md).

## 1. One-paragraph summary

Rustegon is a distributed, transactional, multi-model NoSQL database written in Rust. Every node runs the same single binary `rustegond`. The keyspace of all databases is an ordered, versioned (MVCC) key-value space split into **ranges**; each range is replicated with **Raft** across nodes and stored locally in a purpose-built **LSM-tree** storage engine. On top of the MVCC key-value layer sit the logical models — **documents**, **wide-column tables** and **time series** — the **RGQL** query engine, transactional secondary/full-text/geo indexes, asynchronous map-reduce and vector indexes, and change data capture. Clients talk to any node through **gRPC** (official .NET and Java drivers) or **REST/JSON** (Angular GUI, tooling). Single-node mode is the same code with replication factor 1.

## 2. Layered architecture

```mermaid
flowchart TB
  subgraph Clients
    NET[.NET driver]:::c
    JAVA[Java driver]:::c
    GUI[Angular 22 GUI]:::c
    CLI[rustegon CLI]:::c
  end
  subgraph Node["rustegond (every node identical)"]
    direction TB
    NETL["Network layer — rustegon-net<br/>TLS (rustls), gRPC (tonic), REST (axum), WebSocket"]
    SEC["Security — rustegon-security<br/>authn, RBAC, audit, rate limit"]
    SQL["Query layer — rustegon-query<br/>RGQL parser, planner, optimizer, executor"]
    IDX["Index layer — rustegon-index<br/>secondary, FTS, geo, vector, map-reduce, advisor"]
    MOD["Model layer — rustegon-doc / catalog / timeseries<br/>RDoc encoding, schemas, key encoding"]
    TXN["Transaction layer — rustegon-txn<br/>coordinator, parallel commit, intents, deadlock detection"]
    DIST["Distribution layer — rustegon-cluster<br/>range routing, leases, placement, rebalancing, splits"]
    REPL["Replication — rustegon-raft<br/>multi-Raft, log store, snapshots"]
    MVCC["MVCC — rustegon-mvcc<br/>versioned keys, HLC, GC, merge operators"]
    STO["Storage engine — rustegon-storage<br/>LSM tree, block cache, compression, encryption"]
    CDC["rustegon-cdc<br/>change feeds, subscriptions"]
    JOBS["rustegon-jobs<br/>TTL, index builds, backups, advisor"]
  end
  NET & JAVA & CLI -->|gRPC/HTTP2 + TLS| NETL
  GUI -->|HTTPS REST + WebSocket| NETL
  NETL --> SEC --> SQL --> IDX --> MOD --> TXN --> DIST --> REPL --> MVCC --> STO
  REPL -.apply.-> CDC
  JOBS -.-> TXN
  classDef c fill:#eef,stroke:#88a
```

Dependencies only point downward (enforced by crate graph, see [repository-structure.md](../implementation/repository-structure.md)). `rustegon-cdc` and `rustegon-jobs` are cross-cutting services that use the public interfaces of lower layers.

## 3. Components and responsibilities

| Component (crate) | Responsibility | Key interfaces (Rust) | Detailed design |
|---|---|---|---|
| `rustegon-common` | Error types, error codes, config primitives, ids, clocks traits, metrics helpers | `Error`, `ErrorCode`, `Clock` | — |
| `rustegon-storage` | Local durable ordered KV: LSM, block cache, compression, encryption, ingestion, checkpoints | `Engine`, `WriteBatch`, `Snapshot`, `Iterator` | [storage-engine.md](storage-engine.md) |
| `rustegon-mvcc` | Versioned keys, intents, visibility rules, GC, counter merge | `MvccReader`, `MvccWriter`, `Hlc` | [transaction-management.md](transaction-management.md) |
| `rustegon-raft` | Multi-Raft over `raft-rs`, Raft log store, snapshots, quiescence | `RaftGroup`, `Proposal`, `LogStore` | [replication.md](replication.md) |
| `rustegon-cluster` | Membership (gossip), meta ranges, range descriptors, leases, routing, placement/rebalancing, splits/merges, node liveness | `RangeCache`, `Router`, `Allocator` | [distributed-architecture.md](distributed-architecture.md) |
| `rustegon-txn` | Transaction coordinator, parallel commit, intent resolution, txn records, wait queues, deadlock detection, consistency levels | `TxnCoordinator`, `Txn` | [transaction-management.md](transaction-management.md) |
| `rustegon-doc` | RDoc binary format, JSON ↔ RDoc, value ordering, key encoding of values | `Document`, `Value`, `KeyEncoder` | [data-model.md](../specifications/data-model.md) |
| `rustegon-catalog` | Databases, collections, tables, schemas, validators, index definitions, revisions config; versioned schema leases | `Catalog`, `CollectionDesc` | [database-engine.md](database-engine.md) |
| `rustegon-index` | Index maintenance & lookup for all index kinds; index builder; advisor | `IndexMaintainer`, `IndexScan` | [indexing.md](../specifications/indexing.md) |
| `rustegon-query` | RGQL lexer/parser, binder, logical/physical planning, CBO, statistics, executor, distributed execution | `parse`, `plan`, `execute` | [query-engine.md](query-engine.md) |
| `rustegon-timeseries` | Bucketing, columnar codecs, time functions | `BucketWriter`, codecs | [data-model §7](../specifications/data-model.md#7-time-series-collections) |
| `rustegon-cdc` | Rangefeeds, resolved timestamps, change streams, durable subscriptions | `RangeFeed`, `ChangeStream` | [data-model §9](../specifications/data-model.md#9-change-events) |
| `rustegon-xdc` | Cross-cluster (cross-DC) async replication, conflict resolution | `XdcStream`, `ConflictResolver` | [replication §8](replication.md#8-cross-cluster-replication-xdc) |
| `rustegon-jobs` | Durable background job framework (leased, resumable): TTL, index build, backup, advisor, GC | `Job`, `JobRegistry` | [database-engine §7](database-engine.md#7-background-jobs) |
| `rustegon-security` | Users, roles, SCRAM, X.509, API keys, sessions, RBAC evaluation, audit, KMS providers | `Authenticator`, `Authorizer`, `KeyProvider` | [security.md](security.md) |
| `rustegon-net` | TLS config, listeners, cert reload, inter-node RPC transport | `Listener`, `NodeTransport` | [protocol.md](../specifications/protocol.md) |
| `rustegon-server` | gRPC services, REST API, WebSocket, GUI static hosting, health, metrics endpoint | services | [protocol.md](../specifications/protocol.md) |
| `rustegon-backup` | Backup/restore/PITR, destinations | `BackupJob`, `RestoreJob` | [backup-restore.md](../deployment/backup-restore.md) |
| `rustegond` (bin) | Process entry point, config loading, wiring, signal handling, Windows service | — | — |
| `rustegon-cli` (bin `rustegon`) | init, admin, shell (RGQL REPL), import/export, backup, debug zip | — | — |
| `rustegon-sim` | Deterministic simulation harness (single-threaded runtime, simulated network/disk/clock) | — | [chaos-testing.md](../testing/chaos-testing.md) |
| `rustegon-bench` | Benchmark workloads and runner | — | [performance-benchmarks.md](../testing/performance-benchmarks.md) |

## 4. Request lifecycle (write in a transaction)

```mermaid
sequenceDiagram
  autonumber
  participant C as Client (driver)
  participant G as Gateway node (any)
  participant L1 as Leaseholder range A
  participant L2 as Leaseholder range B
  participant F as Followers
  C->>G: BeginTxn (implicit) + Update orders/42
  G->>G: authn/authz, parse RGQL, plan (plan cache)
  G->>L1: Put intent orders/42 + index intents (ts = HLC)
  L1->>F: Raft append (pipelined)
  G->>L2: Put intent idx_status/... 
  L2->>F: Raft append
  C->>G: Commit
  G->>L1: EndTxn(STAGING, in-flight writes)  
  Note over G,L2: Parallel commit: txn is committed once STAGING record<br/>and all writes are replicated (quorum)
  L1-->>G: ok (replicated)
  L2-->>G: ok (replicated)
  G-->>C: Committed (commit ts, causality token)
  G-)L1: async: mark COMMITTED, resolve intents
  G-)L2: async: resolve intents
```

## 5. Process model and threading

- **Runtime.** Tokio multi-threaded runtime for network and coordination (`worker_threads = num_cpus`). CPU-heavy query execution runs on a dedicated bounded `rayon` pool (`query.cpu_pool_size`, default `num_cpus`) to avoid starving the reactor; blocking disk I/O (compaction, flush, SST reads on cache miss) runs on a dedicated I/O thread pool (`storage.io_threads`, default 8) using positional reads (`pread`/`ReadFile` with offset). io_uring is a later optimization behind a feature flag (PD-007).
- **Raft.** Raft groups are driven by a fixed number of **raft worker** tasks (`raft.workers`, default `min(num_cpus, 8)`), each owning a shard of groups (no per-group task → scales to 50k ranges). Log writes from all groups on a worker are batched into one fsync (group commit). As implemented (replication.md §2 "Raft workers", PD-420): a worker is a shard of the `RaftStore` with its own lock, driver and ticker loop, range `r` on worker `r % raft.workers`; the workers share the node's log store, whose writes stay serialized by its own lock.
- **Back-pressure.** Admission control per node: token buckets for KV writes (based on L0 file count and memtable stall signals) and for CPU (query pool queue length). Over limit → `RGN-5004 ResourceExhausted` with `retryAfterMs` (retryable).

## 6. Deployment shapes

| Shape | Description | Guarantees |
|---|---|---|
| Single node | `rustegond --single-node`, RF=1, Raft with one voter | Full ACID on one machine; no HA |
| Cluster (1 zone) | ≥ 3 nodes, RF=3 | ACID, survives 1 node failure per range |
| Multi-zone | ≥ 3 zones, RF=3/5 | Survives zone loss |
| Multi-region | ≥ 3 regions, RF ≥ 3 with region survival | Survives region loss, ACID global, WAN latency |
| Cross-cluster (XDC) | 2+ independent clusters with async replication | Local ACID per cluster; cross-cluster RPO > 0; active-active conflict policies |

## 7. Observability

- **Metrics**: Prometheus/OpenMetrics at `GET /metrics` (HTTP listener, auth by default with `monitor` role or scrape token). Mandatory metric families (names are stable API): `rustegon_requests_total{service,method,code}`, `rustegon_request_duration_seconds` (histogram, native buckets), `rustegon_txn_commits_total`, `rustegon_txn_aborts_total{reason}`, `rustegon_txn_restarts_total{reason}`, `rustegon_raft_proposals_total`, `rustegon_raft_leader_ranges`, `rustegon_ranges_quarantined`, `rustegon_range_replication_lag_seconds`, `rustegon_storage_l0_files`, `rustegon_storage_compaction_bytes_total`, `rustegon_storage_block_cache_hit_ratio`, `rustegon_storage_disk_used_bytes`, `rustegon_cdc_resolved_lag_seconds`, `rustegon_index_build_progress_ratio`, `rustegon_vector_index_lag_seconds`, `rustegon_ttl_deleted_total`, `rustegon_auth_failures_total`, `rustegon_clock_offset_seconds{peer}` (with `rustegon_clock_rtt_seconds{peer}`: the clock offset monitor's last fresh measurement of each peer, consistency.md §6; declared without samples on a single node, PD-410).
- **M4 single node** (*Provisional (PD-059)*): `GET /metrics` at the root of the REST listener (`cluster_view`, i.e. the `monitor` role or an API key of a monitor user) serves the M4 families: `rustegon_build_info`, `rustegon_ready`, `rustegon_requests_total{service,method,code}` (`code` = `ok`, RGN code, `grpc_<n>`, `cancelled`), `rustegon_errors_total{code}`, `rustegon_request_duration_seconds{service,method}` (fixed buckets 0.5 ms…60 s; the text format has no native histograms), `rustegon_executor_{in_flight,queued,max_in_flight}`, `rustegon_auth_failures_total`, `rustegon_lockouts_total`, `rustegon_rate_limited_total{class}`, `rustegon_audit_write_failures_total`, `rustegon_active_sessions`, `rustegon_active_transactions`, `rustegon_open_cursors`, `rustegon_txn_commits_total`, `rustegon_txn_aborts_total{reason}`, `rustegon_txn_restarts_total{reason}`, `rustegon_range_replication_lag_seconds{range,replica}`, `rustegon_range_replication_match_lag_entries{range,replica}`, `rustegon_range_replication_applied_lag_entries{range,replica}` (M5 lane RT: per follower, on the range's leader only; the families are declared on every node; replication.md §7), `rustegon_storage_healthy`, the `rustegon_storage_*` families, `rustegon_cert_expiry_seconds{cert}`, and with `[backup.pitr]` enabled the `rustegon_backup_pitr_*` families (archived segments/bytes, unarchived bytes, continuity breaks, failed passes, last archived timestamp; backup-restore.md "Point-in-time recovery"). Label values come from closed sets only (declared RPCs/REST templates, catalog codes, enums). Change data capture (M8a lane CS, *Provisional (PD-339)*; no labels, subscription names are user data): `rustegon_cdc_open_streams`, `rustegon_cdc_events_delivered_total` (Watch and Consume, redeliveries included), `rustegon_cdc_resolved_lag_seconds` (how far the last resolved timestamp handed out trails the clock; a sample only while a stream or worker is open), `rustegon_cdc_subscriptions`, `rustegon_cdc_subscription_workers`, `rustegon_cdc_subscription_queued_events`, `rustegon_cdc_subscription_unacked_batches`, `rustegon_cdc_protected_timestamp_age_seconds`, `rustegon_gc_protected_timestamp_age_seconds` (ADR-048: age of the oldest unexpired protected timestamp, no sample without one) (age of the oldest acknowledged frontier; a sample only with subscriptions; alert when it approaches `cdc.subscription_retention_secs`). Raft, TTL and index builds (M15 lane GB, *Provisional (PD-806)*; no labels): `rustegon_raft_proposals_total` (commands and leases this node proposed as a leader; 0 on a single node), `rustegon_raft_leader_ranges` (1 on a single node; over the cluster they add up to the number of ranges), `rustegon_ttl_deleted_total` (counted on the node that ran the sweep) and `rustegon_index_build_progress_ratio`, how far the least advanced index build driven by this node has read its collection: from the hash bucket it reached, or in a range-sharded collection from the documents counted by the last `ANALYZE`; no sample without a build, or when neither is known. The vector family arrives with its milestone (PD-059). Readiness: `GET /api/v1/health/ready` (no auth) is 200 while serving with a healthy store, 503 `starting`/`draining`/`unhealthy` otherwise; `listen.drain_delay_secs` keeps a shutting-down node serving with readiness 503 before its listeners close.
- **Tracing**: OpenTelemetry (OTLP exporter, off by default; deferred to distributed execution, M7, PD-059); `tracing` crate spans everywhere; trace ids propagate via gRPC metadata `traceparent` (W3C), also between nodes: a forwarded call and every range request carry the id of the client's call, sent by it or made by the gateway (NFR-OBS-001; `rustegon-common::trace`). The log lines written while an engine call runs carry it, and a range request of 100 ms or more is in the `slow_query` channel of the node that served it.
- **Logs**: `tracing-subscriber` JSON to file with rotation (daily or 100 MiB, keep 14) plus stderr; channels: `main`, `audit`, `slow_query`, `security`. Fields: `ts`, `level`, `node_id`, `channel`, `msg`, `trace_id`, contextual key/values.
- **Diagnostics**: `rustegon debug zip`, `/api/v1/diagnostics/*` (range status, hot ranges, lock waits, running queries, jobs).
- **Diagnostics bundle** (M14, FR-OPS-006, AC-OPS-006, PD-781). `rustegon debug zip --out <file.zip> [connection options]` writes one zip about **the node it talks to** (run it once per node: nodes do not know each other's client addresses), built by the CLI from REST calls with the caller's session; it needs `cluster_manage` (the rule of `UpdateSettings`: logs can quote statements). Entries, all under `rustegon-debug-<node id>-<UTC stamp>/`: `manifest.json` (`bundleFormat: 1`, CLI version, node id, time, and for every entry its path, HTTP status and, when it failed, the error — a failed call does not fail the bundle, a single node's refused cluster calls included); `server-info.json`; `health-ready.json`; `settings.json` (as `GET /settings` gives them: secret values redacted by the server); `cluster-members.json`, `cluster-ranges.json`, `cluster-version.json`; `databases.json` (names only); `restore-status.json` (backups are listed per destination, which the CLI does not know: not in the bundle); `metrics.txt` (OpenMetrics); `logs.ndjson` — the newest bytes of the node's JSON log files, whole lines, oldest first, `--log-bytes` (default 64 MiB, at most 1 GiB) through `GET /api/v1/diagnostics/logs?maxBytes=` (REST only). Never in a bundle: documents, users, roles, API keys, key files, certificates' private keys, the configuration file itself. Nothing is redacted by the CLI: every source already keeps secrets out (`Redacted<T>`, TC-OPS-003), which TC-OPS-009 checks with canaries. The console's "Generate debug bundle" (angular-gui.md S18) and the other `/api/v1/diagnostics/*` views are not part of 1.0.

## 8. Configuration

Single TOML file (`rustegon.toml`), overridable by environment variables `RUSTEGON__SECTION__KEY` and CLI flags (precedence: flag > env > file > default). Dynamic settings (changeable at runtime, cluster-wide) are stored in the system `settings` collection and propagated via gossip; static settings require restart. Full reference generated from code ([settings.md](../reference/settings.md), printed by `rustegon config reference`) and checked in CI against [implementation-rules.md §5](../implementation/implementation-rules.md#5-configuration). Minimal example:

```toml
[node]
data_dir = "/var/lib/rustegon"
locality = "region=eu-south,zone=eu-south-1a"

[listen]
grpc = "0.0.0.0:7700"   # client gRPC
http = "0.0.0.0:7780"   # REST + GUI + metrics
peer = "0.0.0.0:7710"   # inter-node gRPC (mTLS)

[cluster]
join = ["node1:7710", "node2:7710", "node3:7710"]

[security]
certs_dir = "/etc/rustegon/certs"
encryption_at_rest = { provider = "file", key_file = "/etc/rustegon/kek.key" }
```

Default ports: **7700** client gRPC, **7710** peer, **7780** HTTP(S). (Provisional: PD-009 checks IANA conflicts.)

**Implemented in `rustegond` (M4, single node, *Provisional (PD-054)*).** Registered sections: `[node]`, `[log]`, `[storage]`, `[listen]`, `[security]`, `[tls]`, `[gui]`, `[gc]` (PD-232), `[closed_ts]` (PD-335), `[cdc]` (PD-338), `[ttl]` (PD-390), `[import]` (PD-326), `[auth]`, `[audit]`, `[rate_limit]`, `[lockout]`, `[backup]` (M13a), `[cluster]` and `[raft]` (M5 lane WR; unknown sections/keys are rejected). The peer listener is `cluster.listen`, not `listen.peer`, and the members are the static `cluster.peers` list until the join protocol (T10, PD-299), not `cluster.join` (cluster-deployment.md §3). Not yet: `node.locality`, `[security] encryption_at_rest` (encryption at rest is `storage.encryption`, and `rustegond` refuses to start with it enabled until it is wired end to end in M4 wave 3). Server-owned keys, all static:

| Key | Default | Meaning |
|---|---|---|
| `listen.grpc` | `127.0.0.1:7700` | Client gRPC listener, `ip:port` (port 0 = ephemeral) |
| `listen.http` | `127.0.0.1:7780` | REST listener, `ip:port`; must differ from `grpc` |
| `listen.shutdown_grace_secs` | `30` (0–600) | Drain time of a graceful shutdown before connections are closed |
| `listen.drain_delay_secs` | `0` (0–600) | Seconds a shutdown keeps serving with `/api/v1/health/ready` = 503 before the listeners stop accepting (PD-059) |
| `gui.enabled` | `true` | Serve the embedded GUI under `/ui` of the REST listener and redirect `/` there; `false` = `/ui` is an unknown path (ADR-027, PD-130; protocol.md §4 "GUI assets") |
| `gc.ttl_secs` | `14400` (600–2592000) | MVCC history kept, in seconds (storage-engine.md §11, ADR-005): every 5 min the node collects the versions shadowed for longer, compactions then reclaim the space; reads further in the past fail with the retryable RGN-2007 (PD-232) |
| `closed_ts.target_duration_ms` | `3000` (0–60000; cluster mode ≥ 1000) | How far resolved timestamps of change streams and subscriptions (data-model.md §9) trail the clock, in ms; the same key is the closed-timestamp target of replication.md §5. A transaction that writes within this time of its start is not pushed by an open change stream; events are delivered this much after their commit. 0 = no lag (PD-335) |
| `closed_ts.publish_interval_ms` | `200` (0–60000) | Cluster mode: how often the leaseholder publishes its range's closed timestamp (replication.md §5, PD-370); each publication is one log entry; 0 = only change streams publish one, at each poll. |
| `cdc.subscription_retention_secs` | `86400` (0–2592000) | How long a data subscription holds MVCC GC back at its oldest acknowledged frontier (data-model.md §9 "Protected timestamps"); a subscription that acknowledged nothing for longer fails with RGN-1032. Values ≤ `gc.ttl_secs` hold nothing (PD-338) |
| `ttl.interval_secs` | `60` (1–3600; at most half of `max_lag_secs`) | Seconds between two passes of the TTL sweeper (`ttl_delete`, database-engine.md §7) when no expired document is left (PD-390) |
| `ttl.rate` | `10000` (1–10000000) | Expired documents the sweeper deletes per second at most while its backlog is younger than half of `max_lag_secs` (indexing.md §5.4) |
| `ttl.max_lag_secs` | `600` (2–604800) | Bound of FR-TTL-002 on the time from expiry to physical deletion: once the oldest possible due document is half of it old, the sweeper stops pausing for `rate` until a pass leaves nothing due (PD-390). Holds while the node deletes faster than documents expire |
| `xdc.max_retention_secs` | `86400` (60–2592000) | Cluster mode, as an XDC source: how long a stream's history is held (protected timestamp `xdc_stream`) without a pull from its target; a target away longer must re-create its stream (ADR-049 point 6, DEC-050 (3)) |
| `xdc.poll_interval_ms` | `1000` (10–60000) | Cluster mode, as an XDC target: pause of a stream job between two steps (ADR-049 point 11, DEC-050 (3)) |
| `import.sort_buffer` | `268435456` (1 MiB–64 GiB) | Bytes of entries one bulk import (FR-BLK-002) sorts in memory before spilling a run (bulk-import.md §4); an import holds up to twice this, one buffer filling while the previous one is written (bulk-import.md §9a, PD-331) |
| `import.max_staging_bytes` | `274877906944` (1 MiB–1 PiB, ≥ `sort_buffer`) | Disk bytes of staging and sideloaded files one bulk import may hold; beyond it `RGN-5004 reason=import_staging_quota` |
| `import.max_duration_secs` | `21600` (60–604800) | Longest bulk import, start to publish; beyond it `RGN-5006` |
| `import.target_file_size` | `67108864` (1 MiB–4 GiB) | Size of the SST files a bulk import ingests |
| `import.ingest_group_bytes` | `268435456` (1 MiB–16 GiB, ≥ `target_file_size`) | Bytes of SST files ingested per replicated command. The `[import]` limits apply to `ImportService.Import`, REST `…/import`, `rustegon import` and the logical restore (which loads through the fast path) |
| `security.tls` | `false` | TLS on the client listeners (single node; always on in cluster mode, where `false` is refused) (security.md §5, ADR-034) |
| `security.certs_dir` | `<data_dir>/certs` | Directory of the default `ca.crt`, `node.crt`, `node.key` |
| `security.cursor_token_key_file` | none | File of the key sealing cursor continuation tokens (64 hex digits), created owner-only if missing; must be the same on every node. Without it the key is derived from the cluster secret, so tokens open on every node (PD-804) |
| `security.turnkey_admin` | `false` | First start without an admin password file: create `admin` with the password `admin`, which must be changed at first login; while it is unchanged the node refuses to start with a listener not on loopback (RGN-1001 `reason = turnkey_password_exposed`). Written by `rustegon init --turnkey` for the MSI/DEB/RPM turnkey install (ADR-036) |
| `tls.*` | see security.md §5 | Certificate paths default to files in `certs_dir`; `watch_secs = 10` |
| `backup.allowed_destinations` | `[]` | Backup destinations allowed besides `<data_dir>/backups` (absolute directories, `file://`, `s3://bucket[/prefix]`; a TOML array, comma-separated in env/flags; PD-082, backup-restore.md "Destination allowlist") |
| `backup.s3.*` | see backup-restore.md "S3-compatible destination" | Nested table `[backup.s3]` (configuration file only): credentials file, endpoint, region, CA, part size, retries, timeouts |
| `backup.azure.*`, `backup.gcs.*` | see backup-restore.md "Azure Blob and GCS destinations" | Nested tables (configuration file only, PD-764): credentials file, endpoint, CA, part size, retries, timeouts |
| `cluster.enabled` | `false` | Cluster mode (replication.md §2 "Cluster mode in `rustegond`"): the store's range is a Raft replica of this node and `cluster.peers`; TLS mandatory (`security.tls = false` is refused, ADR-034); `[backup.pitr]` and `security.turnkey_admin` are refused at start, physical backups and online restores per request (RGN-2009 `reason = cluster_mode`; cluster backup is M13b) |
| `cluster.node_id` | `1` (1–4294967295) | This node's id, its replica id in the Raft group (PD-300) |
| `cluster.listen` | `127.0.0.1:7710` | Peer listener `ip:port` (raw frames over mutual TLS, replication.md §2 "Peer transport") |
| `cluster.peers` | `[]` | The other members, each `ID=NAME@IP:PORT[/SERVER_NAME]`: node id, CN of its node certificate, peer address (an IP), and the name its certificate must match when dialled (default: the IP); a TOML array, comma-separated in env/flags |
| `cluster.time_until_store_dead_secs` | `300` (60–604800) | Cluster mode: seconds a node's liveness record must have been expired before the node counts as dead (distributed-architecture.md §2 "Dead store", the spec's `server.time_until_store_dead`; FR-REP-002, PD-632); its replicas are then re-created elsewhere (allocator, wave 4). The heartbeat interval (4.5 s) and expiry (9 s) are fixed |
| `range.num_replicas` / `range.constraints` | `3` (0–7) / none | Cluster mode, the allocator (distributed-architecture.md §5, lane AL, PD-672, PD-673): voters per range kept on live nodes with diverse localities, a dead node's replicas replaced (0 = this node moves no replica; range 1 stays on every member); constraints `+tier=value` (required) / `-tier=value` (prohibited) matched against `cluster.localities`. The allocator runs after each split-queue pass (`queue_interval_ms`) |
| `node.locality` | none | Cluster mode: the locality this node declares, `tier=value,tier=value`, widest tier first (e.g. `region=eu,zone=a`); published as the node's locality record and read by every node's allocator (distributed-architecture.md §5 "Node-declared localities", PD-770). An entry of `cluster.localities` for the node overrides it. Static. |
| `node.advertise` | none | The address clients reach this node at, `host` or `host:port` (default port: the one of `listen.grpc`); an IPv6 address in brackets, never an unspecified one. Published as the node's advertised address record (`0x02 'a'`, database-engine.md §2.5) and announced by every node in `GetServerInfo.node_addresses` while the node is live, not draining and not leaving; empty: not announced (DEC-067). |
| `cluster.localities` | none | Cluster mode: every member's locality, `ID:tier=value;tier=value` (e.g. `2:region=eu;zone=b`), the same list on every node, for the allocator's diversity and constraints (PD-673) |
| `range.max_bytes` / `split_qps` / `split_qps_secs` / `queue_interval_ms` | `536870912` (1 MiB–1 TiB) / `2500` (1–10000000) / `10` (1–3600) / `1000` (0–600000) | Cluster mode, the split queue (distributed-architecture.md §4, lane ST, PD-570…PD-574): a range larger than `max_bytes` (approximate, from its SST files) splits at its median key; a range serving more than `split_qps` requests per second for `split_qps_secs` splits at the median of its sampled request keys; each node's queue looks at the ranges whose lease it holds every `queue_interval_ms` (0 = this node starts no split, including those `ALTER COLLECTION … SPLIT AT` asks for, and no merge). `range.split_cpu_percent` (default `0` = off, 0–10000; PD-572, PD-711): a range whose evaluation keeps this share of one core busy (wall time minus waits for latches, replication and log syncs, measured only while the rule is on) for `split_qps_secs` splits like a range above `split_qps`; with the rule on, a range busier than half of it is not cold for a merge and a pair busier than it together does not merge |
| `range.auto_split` | `true` | Cluster mode (PD-578, PD-584): whether `max_bytes` and `split_qps` split ranges on their own. On by default (DEC-037); it was off under DEC-036 until change streams and closed timestamps worked on a store with several ranges (PD-578 (a), lane RZ); `ALTER COLLECTION … SPLIT AT` splits either way. |
| `range.auto_merge` / `merge_max_bytes` / `merge_qps` / `merge_after_secs` | `true` / `33554432` (1 MiB–1 TiB) / `1250` (1–10000000) / `600` (1–86400) | Cluster mode, the merge queue (distributed-architecture.md §4, lane MQ, PD-574 (a), PD-590…PD-594): whether two adjacent ranges merge on their own (on by default, DEC-037, PD-593); each below `merge_max_bytes` and together below `max_bytes`, each below half of `merge_qps` requests per second for `merge_after_secs`. Requested split points (`SPLIT AT`) are never merged across until `ALTER COLLECTION … UNSPLIT AT` forgets them (PD-592); a range frozen for a merge is completed whatever these settings. With `auto_split` and `auto_merge` both on, `merge_qps` above `split_qps` is refused at start (a merged range could split again by load at once; PD-594 (b), PD-710) unless `range.allow_merge_qps_above_split_qps = true` (default `false`). |
| `raft.max_inflight_bytes` | `33554432` (1 MiB–4 GiB) | Cluster mode: bytes of log entries a leader sends one follower beyond its match index before it waits for acknowledgements; one entry always goes when nothing is in flight (replication.md §7 "Flow control", PD-400) |
| `raft.log_segment_size` / `log_retention_entries` / `snapshot_rate` / `tick_interval_ms` | `134217728` / `10000` / `33554432` / `100` | Raft log segment size (single node too), entries a leader keeps for a lagging follower, snapshot send rate per store (bytes/s), Raft tick (replication.md §2) |
| `raft.workers` | `0` = `min(available CPUs, 8)` (0–256) | Cluster mode: raft workers a node spreads its ranges over, range `r` on worker `r % workers`, each with its own lock, ready loop, ticker loop and log batch (replication.md §2 "Raft workers", PD-420); static, nothing about it is persisted |
| `raft.lease_duration_ms` | `3000` (100–600000; ≥ 4 × `cluster.max_clock_offset_ms`) | Cluster mode: duration of a range lease, extended by the holder at half of it; after a leaseholder crash the range is unavailable for at most this plus the clock margin and a tick, 3.6 s by default (replication.md §4 "Failover time", FR-REP-004, PD-363); a shorter value refused at startup |
| `backup.pitr.enabled` / `destination` / `segment_interval_secs` / `max_unarchived_bytes` | `false` / — / `300` / `1073741824` | Nested table `[backup.pitr]` (configuration file only; FR-BKP-002, PD-066, PD-089): archive every sealed Raft log segment to `destination` (must pass the backup allowlist, else the start fails with RGN-4002), roll at least every `segment_interval_secs` (the RPO), break PITR continuity rather than keep more than `max_unarchived_bytes` of unarchived log (writes never block); see backup-restore.md "Point-in-time recovery" |

Files in the data directory: `store/` (engine), `backups/` (default backup destination), `snapshots/` (local snapshots), `backup-staging/` (transient), `audit/` (audit segments), `logs/` (JSON logs unless `log.dir`), `certs/` (default certificate location), `initial-admin-password` (only when the first admin's password was generated). The binary prints `rustegond ready grpc=<addr> http=<addr>` on stdout once both listeners are bound; `--admin-password-file` (or `RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE`) provides the first admin's password; `--stop-on-stdin-eof` makes the end of standard input a graceful shutdown (supervisors, tests).

## 9. System limits (defaults, configurable where marked ⚙)

| Limit | Value |
|---|---|
| Document size | 16 MiB |
| Nesting depth | 100 |
| `_id` encoded size | 1 KiB |
| Field name | 1 KiB UTF-8 |
| Database name | 1–64 chars `[a-z0-9_-]`, not starting with `_` (reserved for system) |
| Collection name | 1–120 chars `[A-Za-z0-9_.-]`, not starting with `system.` |
| Indexes per collection | 64 |
| Compound index fields | 32 |
| Index key size | 4 KiB |
| Vector dimensions | 4096 |
| Txn write set ⚙ | 64 MiB / 100 000 keys |
| Txn max duration ⚙ | 60 s |
| Request payload ⚙ | 48 MiB |
| Range size ⚙ | split at 512 MiB, target 256 MiB |
| Max clock offset ⚙ | 500 ms (`cluster.max_clock_offset_ms`; 0 refused in cluster mode; the offset monitor stops a node beyond 400 ms, PD-410) |
| Cursor idle timeout ⚙ | 10 min |

## 10. Architectural limits and non-goals (explicit)

- No wire compatibility with MongoDB, RavenDB or Cassandra protocols in 1.0 (ADR-002); migration tools import their exports.
- No SQL-standard compliance (RGQL is SQL-inspired, not SQL).
- No cross-cluster serializable transactions (XDC is asynchronous by design).
- Strong consistency requires bounded clock offset (≤ `max_clock_offset`); nodes exceeding it shut themselves down (see [consistency.md §6](consistency.md#6-clocks)).
- No byzantine fault tolerance.
- macOS is not a production platform.
