# Development Phases and Roadmap

> Status: **Definitive** sequence and exit criteria; durations are **estimates** (person-weeks for a team of 4–6 engineers assisted by Claude Code), not commitments.
> Documentation phases 1–6 (analysis → delivery) of the master prompt are **complete** (see PROGRESS.md). This file defines the **implementation** milestones M0–M15.
> Rule: a milestone starts only when its dependencies' exit criteria are met; within a milestone, tasks are ordered.
> **Revised 2026-11-06 by DEC-019** (positioning "the PostgreSQL of NoSQL": correctness, ACID by default, large workloads, easy backup/restore first, breadth second). Milestone and requirement IDs are unchanged; M7, M8, M13 and M14 are split into an early part (a) and a later part (b), and work is grouped into releases R1 → R2 → R3 → extension tier. The 1.0 scope of M10 and of the extension tier is open in PD-035.

## 1. Overview

```mermaid
flowchart LR
  subgraph R1[R1 single-node release]
    M4[M4 Server, API, security v1] --> M13a[M13a Single-node backup/restore, PITR, dump]
    M4 --> M11[M11 Drivers: .NET, Java first]
    M4 --> M12[M12 Angular GUI core]
    M13a & M11 & M12 --> M14a[M14a Docker image + archives]
  end
  subgraph R2[R2 high availability]
    M5[M5 Raft replication] --> M8a[M8a TTL, CDC, revisions, doc counters]
    M7a[M7a Aggregation + bulk]
  end
  subgraph R3[R3 scale-out]
    M6[M6 Sharding + distributed txns] --> M13b[M13b Cluster backup, incremental, KMS, OIDC]
  end
  subgraph EXT[Extension tier, scope per PD-035]
    M7b[M7b Joins, FTS, geo, auto-index]
    M8b[M8b Tables, time series]
    M9[M9 Map-reduce, vector]
    M10[M10 Multi-DC, XDC, consistency levels]
  end
  M0[M0 Foundation] --> M1[M1 Storage engine] --> M2[M2 Document core + MVCC + local txns] --> M3[M3 Query v1 + indexes] --> M4
  M14a --> M5
  M4 --> M7a
  M8a --> M6
  M6 --> M7b & M8b
  M7b & M8b --> M9
  M6 & M8a --> M10
  M13b --> M14[M14 Full packaging: MSI, DEB/RPM, signing, upgrades]
  M14 --> M15[M15 Hardening, benchmarks, 1.0 GA]
```

| MS | Name | Est. | Depends on | Release |
|---|---|---|---|---|
| M0 | Foundation | 2 w | — | — |
| M1 | Storage engine | 10 w | M0 | — |
| M2 | Document core, MVCC, single-range transactions | 6 w | M1 | — |
| M3 | Query engine v1, secondary indexes, validators | 8 w | M2 | — |
| M4 | Server, gRPC/REST, auth, RBAC, TLS, CLI, observability | 6 w | M3 | R1 |
| M13a | Single-node backup/restore: online consistent backup, verify, restore, local snapshots, single-node PITR, logical dump/restore (FR-BKP-001…003/005/006 single-node part, FR-BKP-007) | 4 w | M4 | R1 |
| M11 | .NET and Java drivers + conformance suite (R1), then Node.js, Rust, Python and Go drivers (DEC-014) | 8 w (parallel) for .NET + Java; the other four estimated when their specs are written | M4 (API v1 frozen subset) | R1 (.NET, Java), later releases (others) |
| M12 | Angular GUI: core screens for R1 (data, query, indexes, security, backup), cluster screens as their server features land | 10 w (parallel) | M4 | R1 (core) |
| M14a | Docker image + compose, zip/tar.gz archives, first-run wizard, unsigned dev builds | 2 w | M13a, M11 (.NET, Java), M12 core | R1 |
| M5 | Raft replication (single range → many ranges, fixed placement) | 8 w | M4; starts after R1 exit (DEC-021: may start before the R1 soak) | R2 |
| M7a | Aggregation pipeline (single node, spill) + bulk writes | 4 w | M4 | R2 |
| M8a | TTL, CDC/change streams, revisions, document counters | 5 w | M5 | R2 |
| M6 | Sharding, splits/merges, rebalancing, distributed txns, distributed aggregation fragments | 10 w | M5, M8a | R3 |
| M13b | Cluster-consistent and incremental backups, all destinations, schedules, KMS providers, OIDC | 4 w | M6 | R3 |
| M7b | Joins, FTS, geo, auto-indexing, hidden indexes | 6 w | M6 | 1.x module (DEC-049) |
| M8b | Wide-column tables, time series | 4 w | M6 | 1.x module (DEC-049) |
| M9 | Map-reduce and vector indexes, continuous aggregates | 6 w | M7b, M8b | 1.x module (DEC-049) |
| M10a | Consistency levels and write concerns, causality tokens, XDC active-passive, locality tags with `zone` survival | 4 w (estimate) | M6, M8a | 1.0 (DEC-049) |
| M10b | Region survival, home regions, global tables, XDC active-active, PN-counters | 4 w (estimate) | M10a | 1.x (DEC-049) |
| M14 | Full packaging: MSI, DEB/RPM, signing, upgrade tooling | 3 w | M13b, M10a (DEC-049) | 1.0 |
| M15 | Hardening, chaos, long-running tests, benchmarks, docs → 1.0 GA | 8 w | M14 | 1.0 |

### 1.1 Releases (DEC-019)
- **R1 — single node** (preview): a complete, usable single-node database: server with TLS/auth/RBAC, RGQL, indexes, validators, ACID transactions, backup/restore/PITR/dump in one command, .NET and Java drivers, GUI, Docker image. Exit: exits of M4, M13a, M11 (.NET + Java), M12 core screens, M14a; a 24 h soak on one node (workload and thresholds PD-157, `scripts/soak.ps1`; run on the tag `r1-soak` while R2 proceeds, DEC-021; the run of 2026-11-27/28 is accepted with one host-bound p99 window, DEC-022).
- **R2 — high availability**: 3-node replicated clusters with automatic failover, aggregation, bulk, TTL, CDC, revisions. Exit: exits of M5, M7a, M8a.
- **R3 — scale-out**: sharding and distributed transactions, cluster backup, KMS, OIDC. Exit: exits of M6, M13b.
- **1.0 GA** (DEC-049): R3 + M10a, then M14 + M15. M10b, M7b, M8b and M9 follow in 1.x releases.
- The extension tier is built behind cargo features, so a 1.x release can ship each module once it is done.

## 2. Milestones in detail

### M0 — Foundation
**Goal**: workspace and engineering system so every later task lands in a working CI.
Tasks: (1) Cargo workspace with all crates as empty libs + lint config (coding-standards §3.1); (2) `rustegon-common`: `Error`, `ErrorCode` generated from `proto/errors.yaml` (build script) + docs table generator; (3) `rustegon-sim-api` traits (Clock, Rng, FileSystem, Network, Spawner) with production impls; (4) settings registry + TOML/env/flag loader (FR-OPS-002 logging setup with `tracing` JSON + rotation); (5) CI (GitHub Actions): fmt, clippy, deny, audit, nextest on Linux x64/arm64 + Windows, coverage upload; (6) `bins/rustegond` skeleton (`--version`, config dump with redaction); (7) proto skeleton with `buf lint`; (8) CONTRIBUTING, SECURITY policy.
**Exit**: CI green on 3 targets; `rustegond --version` builds; config loader tests (TC-OPS-001…003).
**Requirements**: FR-OPS-002, NFR-MNT-001, NFR-PORT-001.

### M1 — Storage engine
Tasks in order: memtable → SST writer/reader (blocks, index, filter, checksums) → MANIFEST/versions → flush → leveled compaction (dynamic levels) → iterators (merging, snapshots) → block cache → compression (FR-CMP-001) → encryption hooks (FR-EAR-001 format; file KEK provider stub) → range tombstones → merge operators → ingestion → checkpoints → admission signals → metrics → simulated FS crash tests → Windows file semantics → storage benchmark harness (BM-STO-*, absolute targets).
**Exit**: TC-STO-001…008 & TC-CMP-001…005 green; 24 h randomized crash simulation without invariant violation (may be cumulative over runs on disjoint workloads, DEC-013); BM-STO-* measured into `bench/results/` and PD-020 decided. Misses are profiled and fixed in the engine (ADR-003: no engine substitution).
**Requirements**: FR-CMP-001, FR-EAR-001 (format), NFR-REL-002/003/004.

### M2 — Document core, MVCC, single-range transactions
Tasks: `rustegon-doc` (Value, RDoc, JSON, key encoding; update operators are M3 with FR-DOC-006, DEC-018) → `rustegon-catalog` (descriptors, local-only leases) → `rustegon-mvcc` (versions, intents, HLC, GC) → `rustegon-txn` single-range (intents, txn records, wait queues, SERIALIZABLE/SNAPSHOT/RC, savepoints basic) → Raft-less "local replica" abstraction implementing the same `Replica` trait the Raft layer will implement (apply path with `RangeAppliedState`) → embedded test API.
**Exit**: TC-DOC-001…008, TC-SCH-001, TC-TXN-001…003 (single range, Elle in-process), TC-TXN-007 (savepoints, local), TC-TXN-008 (limits), TC-TXN-004 single-range part (crash at every step through log replay using a single-voter log store) (DEC-018).
**Requirements**: FR-DOC-001…005, FR-SCH-001, FR-TXN-001…003 (single node), FR-TXN-007.

### M3 — Query engine v1 and secondary indexes
Tasks: `rustegon-doc` update operators (FR-DOC-006, TC-DOC-009…012; moved from M2, DEC-018) → lexer/parser/AST/printer (+ AST proto) → binder → logical/physical plans → executor (scan, filter, project, sort, limit, insert/update/delete/upsert) → reference interpreter → secondary/unique/sparse/partial/multikey/wildcard indexes → online index build job (local) → statistics + CBO v1 → EXPLAIN → cursors/pagination → validators.
**Exit**: TC-QL-001…008, TC-IDX-001…005, AC-QL-001/002, differential testing 1 h clean.
**Requirements**: FR-QL-001…008, FR-IDX-001…005, FR-SCH-002/003, FR-DOC-006.

### M4 — Server, API, security v1
Tasks: protos v1 → gRPC services (Auth, Session, Query, Document, Transaction, Schema, Admin subset) → REST + OpenAPI generation → TLS (rustls, cert generation, reload) → SCRAM, API keys, X.509 → sessions → RBAC + privilege matrix test → audit log → rate limiting/lockout → metrics/health endpoints → `rustegon` CLI (init, shell, user/role admin, cert) → EAR file/env providers enabled end-to-end.
**Exit**: TC-API-001…006, TC-SEC-001…010, TC-TLS-001…006, TC-EAR-001…004; single-node product usable end-to-end; API v1 subset frozen for drivers/GUI (tag `api-v1-alpha`).
**Requirements**: FR-API-001…003, FR-SEC-001…006 (minus OIDC), FR-TLS-001…003, FR-EAR-001/002 (file/env), FR-OPS-001/003.

### M5 — Raft replication
Tasks: log store (segments, group commit, purge) → `raft-rs` integration (worker sharding, ready loop) → proposals of evaluated batches → leader leases + liveness range → snapshots via SST streaming → membership changes (joint consensus, learners) → quiescence → closed timestamps → static multi-range placement (pre-split) → node join/init cluster → simulation harness for clusters (rustegon-sim network/disk faults).
**Exit**: TC-REP-001…015; AC-REP-001; WGL linearizability check (Porcupine's algorithm, DEC-034) with leader kills; simulation 10⁴ seeds clean.
**Requirements**: FR-REP-001, 003, 004, FR-CON-004, FR-CMP-002.

### M6 — Sharding and distributed transactions
Tasks: meta ranges & range cache → router (NotLeaseholder handling) → splits (size/load) & merges → allocator (constraints, diversity, rebalancing) → replica GC → node drain/decommission → distributed txn coordinator (pipelined writes, parallel commit, status recovery, read refresh, uncertainty) → distributed deadlock detection → global secondary indexes across ranges → distributed query fragments (pushdown scan/filter/project/partial agg/top-K).
**Exit**: TC-SHD-*, TC-TXN-004…010 (+ Elle on real 5-node cluster with nemesis), AC-TXN-001/002, AC-SHD-001…003, AC-MM-002/003.
**Requirements**: FR-TXN-001…010 (distributed), FR-REP-002, FR-MM-001/002, FR-SHD-001…003, FR-OPS-005.

### M7 — Advanced query (split by DEC-019)
**M7a** (R2, single node first; distributed fragments come with M6): aggregation pipeline (all stages, spill), bulk writes (atomic modes) + SST import fast path — exit TC-AGG-*, TC-BLK-*.
**M7b** (extension tier): the rest of the list below — exit the remaining test families.
Aggregation pipeline (all stages, spill), joins (LOOKUP/INCLUDE/load, hash & INL joins), FTS (analyzers, postings, BM25, WAND, highlight), geo (S2, predicates, near), auto-indexing (advisor + jobs), hidden indexes, bulk writes (atomic modes) + SST import fast path.
**Exit**: TC-AGG-*, TC-JOIN-*, TC-FTS-*, TC-GEO-*, TC-AIX-*, TC-BLK-*; FTS benchmark BM-FTS-01 measured (PD-006 decision).
**Requirements**: FR-AGG-*, FR-JOIN-*, FR-FTS-*, FR-GEO-*, FR-AIX-*, FR-IDX-006, FR-BLK-*.

### M8 — Data types and lifecycle (split by DEC-019)
**M8a** (R2): TTL, counters (doc), revisions, CDC — exit TC-TTL-* (collections), TC-CNT-001 (doc), TC-REV-*, TC-CDC-001…011.
**M8b** (extension tier): wide-column tables (with table TTL and table counters) and time series — exit TC-WCL-*, TC-TS-001…008.
Wide-column tables (DDL, row encoding, cell timestamps, deletes, static, local indexes, aliases for consistency), time series (buckets, codecs, functions), TTL (index, `_expiresAt`, table TTL, job), counters (doc + table), revisions, CDC (rangefeeds, resolved ts, change streams, data subscriptions).
**Exit**: TC-WCL-*, TC-TS-001…008, TC-TTL-*, TC-CNT-001, TC-REV-*, TC-CDC-001…011.
**Requirements**: FR-WCL-*, FR-TS-001/002, FR-TTL-*, FR-CNT-001, FR-REV-*, FR-CDC-001…005.

### M9 — Async indexes
Map-reduce indexes (incremental, min/max retraction, staleness, rebuild swap), continuous aggregates & downsampling for time series, vector indexes (HNSW, quantization, filters, snapshots, exact mode, hybrid RRF).
**Exit**: TC-MRI-*, TC-VEC-*, TC-TS-009/010; BM-VEC-01 measured.
**Requirements**: FR-MRI-*, FR-VEC-*, FR-TS-003.

### M10 — Multi-DC and consistency (split by DEC-049)
**M10a (1.0)**: follower/bounded/session reads and per-operation read consistency, write concern `all`, causality tokens, Cassandra-style aliases, locality tags used for replica diversity with the `zone` survival goal, XDC streams active-passive with a consistent failover cut and an RPO metric.
**Exit (M10a)** (*Provisional, PD-766*): TC-CON-001…007, TC-CON-008…012 for `async_cross_dc`, TC-MDC-001, TC-MDC-005/006; AC-CON-001…005, AC-MDC-001, AC-MDC-004 (active-passive).
**Requirements (M10a)**: FR-CON-001/002/003/005, FR-MDC-001, FR-MDC-002 (`zone`), FR-MDC-004 (active-passive).
**M10b (1.x)**: survival goal `region`, home regions, global tables (non-blocking txns), XDC active-active with lww/crdt/revision_conflict, PN-counters.
**Exit (M10b)**: TC-MDC-002/003/004/007/008, the XDC convergence cases of TC-MM-001…010 (lease balance was M6), TC-CON-008…012 for the other cross-site concerns, TC-CNT-002/005; AC-MDC-002/003, AC-MM-001, AC-CNT-002.
**Requirements (M10b)**: FR-MDC-002 (`region`), FR-MDC-003, FR-MDC-004 (active-active), FR-MM-003, FR-CNT-002.

### M11 — Drivers (parallel track)
Conformance suite format & runner → .NET core (codec + source generator, client, pool, CRUD, query, cursors, txns, sessions, errors, retries, change streams, OTel) → Java core (same order) → samples, docs → publishing pipelines (NuGet, Maven Central staging) → Node.js, Rust, Python, Go drivers (DEC-014: first write their specs, modelled on `dotnet-driver.md` / `java-driver.md`, then the same order as .NET/Java, same conformance suite and connection string grammar; registries npm, crates.io, PyPI, Go modules).
Every driver connects with **hostname, port, username, password and database** (DEC-014): connection string `rustegon://user:password@host:port/database?...` and an equivalent options object with a separate credential.
**Exit**: AC-DRV-001…003, for all six drivers. Tracks server features as they land (feature flags from `GetServerInfo`).

### M12 — GUI (parallel track)
App shell, auth, API client generation → data screens (S05–S08) → query editor (S09–S10) → indexes (S11) → security (S14–S16, S26) → operations (S12, S13, S27) → cluster/monitoring (S17–S21, S24, S25) → backup/restore (S22–S23) → first-run wizard (S02) → a11y & performance passes → embedding into `rustegond`.
**Exit**: AC-GUI-001/002; TC-GUI-001…040.

### M13 — Backup, KMS, OIDC (split by DEC-019)
**M13a — single-node backup/restore (R1, after M4)**: `rustegon backup create|verify|restore` built on storage checkpoints at an MVCC timestamp (online, writes continue), local/NFS and S3-compatible destinations, local snapshots, single-node PITR from archived log segments, logical `rustegon dump` / `rustegon restore` (FR-BKP-007), GUI backup screens S22–S23 (single node). Design: backup-restore.md "Single-node scope".
**Exit (M13a)**: TC-BKP-001 and TC-BKP-004 single-node variants, TC-BKP-005, TC-BKP-006 (MinIO) and TC-BKP-009 (local), TC-BKP-010, TC-BKP-013; AC-BKP-002, AC-BKP-003, AC-BKP-006.
**M13b — cluster (R3, after M6)**: everything below not already delivered by M13a.
Backup job (full, incremental, cluster-consistent ts), destinations, PITR log archive, restore (cluster/db/collection, remapping), local snapshots, verification, schedules; KMS providers (Vault, AWS, Azure, GCP), KEK rotation; DPAPI (PD-014, LocalMachine scope). OIDC for the GUI moved after R3 (DEC-045).
**Exit**: TC-BKP-*, TC-EAR-005/006, AC-BKP-001…005, AC-EAR-002/003.

### M14 — Packaging and installation (split by DEC-019)
**M14a** (R1): Docker image & compose, zip/tar.gz archives, first-run CLI wizard, unsigned dev builds. **M14**: the rest.
**Exit (M14a)** (*Provisional, PD-147*): TC-INS-007 (amd64 + arm64), TC-INS-008 single-node, TC-INS-009 from the archive and from Docker (≤ 10 min, plus a manual walk-through); AC-INS-003 single-node part, AC-INS-004; FR-INS-004 CLI wizard; unsigned archives for windows-x86_64, linux-x86_64, linux-aarch64 with `SHA256SUMS`.
Docker image & compose files, nfpm DEB/RPM + systemd units, WiX MSI + service, signing (PD-019), upgrade tooling (`rustegon upgrade check`), rolling upgrade tests, first-run CLI wizard polish, diagnostics bundle.
**Exit**: TC-INS-001…010, AC-INS-001…004, AC-OPS-004/006.

### M15 — Hardening and GA
Chaos campaigns (chaos-testing.md), 7-day soak, full benchmark suite on REF environments with published results, security review & fuzzing campaign, documentation site (user docs generated from these specs), performance tuning (PD-007/010), release candidate → GA.
**Exit**: all MUST requirements of the 1.0 scope Done (DEC-049: R1–R3 + M10a; requirements of M7b, M8b, M9, M10b belong to 1.x); AC-PERF-001 (all NFR-PERF targets of the 1.0 scope measured, without NFR-PERF-012/013/014, DEC-058; misses documented with mitigation plan, release decision recorded); AC-REL-001…003.

## 3. Cross-milestone rules
- Until the git remote exists (PD-021), "CI green" in exit criteria means `scripts/ci-local.sh` green; the milestone is recorded as "complete (local gate, CI pending)".
- Each milestone ends with: PROGRESS.md updated, traceability statuses updated, changelog entry, tag `mNN-complete`.
- Formats (RDoc, key encoding, SST, log store) are **frozen** at the end of the milestone that introduces them; later changes need a migration (NFR-MNT-004).
- API v1 changes after `api-v1-alpha` must be additive (protocol.md §9).
