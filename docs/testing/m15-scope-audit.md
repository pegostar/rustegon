# M15 lane AU — audit of the 1.0 scope

> Status: **audit done 2026-12-22 on `3e97e281`; the proposal of §2 is accepted by the owner (DEC-059).** Every acceptance criterion of the 1.0 scope (DEC-049, DEC-058) and every NFR outside NFR-PERF was compared with the body of the tests said to prove it. AC-PERF-001 and AC-REL-001/002 are left out: they are M15 work by definition.

**Method and limits.** Four read-only passes over the sources, tests, gate logs and decisions, nothing executed for them. The product gaps marked ✔ in §2 were checked again in the code; the other rows are as the passes reported them, to be confirmed when the work item is opened. Recorded long runs were taken from PROGRESS.md and the exit documents. "Not found" means by text search.

## 1. Result

| | MET | PARTIAL | MISSING | accepted deviation | total |
|---|---|---|---|---|---|
| Acceptance criteria | 50 | 47 | 2 | 4 | 103 |
| NFR (SCAL, REL, SEC, MNT, PORT, USE, OBS, CMPL) | 5 | 18 | 7 | 2 | 32 |

PARTIAL covers both a missing product function (§2) and a test that is smaller or narrower than the criterion (§3).

## 2. Product gaps and proposal

### A. Safety and security — before 1.0
| # | Requirement | Gap |
|---|---|---|
| A1 ✔ | NFR-REL-003, AC-REL-003, storage-engine.md §13 | **Closed 2026-12-22 (ADR-052).** A checksum error on read is detected and reported (`RGN-5002`), but the replica is not quarantined nor rebuilt from its peers |
| A2 ✔ | NFR-REL-004 | **Implemented 2026-12-22 (ADR-054, DEC-062).** `storage.min_free_space` does not exist: writes go on until the disk is full |
| A3 ✔ | AC-REL-003, storage-engine.md §13 | **Implemented 2026-12-22 (ADR-053, DEC-061).** "fsync failure: process exits" is not what the code does (the replica is poisoned, the process stays up); decide which is right, then align and test |
| A4 ✔ | AC-OPS-003 | **Implemented 2026-12-22.** In cluster mode readiness looks at range 1 only |
| A5 ✔ | FR-SEC-004 (MUST) | **Implemented 2026-12-22**; zone configurations have no API to audit yet (PD-673). DDL is never audited; nor are session revocation, XDC and zone changes, account unlock; KEK rotation is logged as `settings_change` |
| A6 ✔ | FR-SEC-006 (MUST), security.md | **Implemented 2026-12-22 (PD-799).** An administrator cannot unlock a locked account (no RPC, REST or CLI), though the console tells users to ask for it |
| A7 ✔ | NFR-SEC-002 | **Closed 2026-12-22 (PD-798).** No vulnerability scan outside Cargo. `npm audit` on 2026-12-22: the GUI ships `dompurify` (high, reported under runtime dependencies with `monaco-editor`); `@angular/build`, `vite`, `cross-spawn` (critical) are development only; the Node driver's runtime dependencies are clean |

### B. Small MUST functions — before 1.0
| # | Requirement | Gap |
|---|---|---|
| B1 ✔ | FR-TXN-010, AC-TXN-009 | **Implemented 2026-12-23 (DEC-063, PD-800).** No listing and no kill of transactions: `SHOW TRANSACTIONS` / `KILL TRANSACTION` parse, then are refused |
| B2 ✔ | FR-IDX-004, AC-IDX-004 | **Implemented 2026-12-23 (DEC-064, PD-803): on request only.** Index statistics are computed but no API exposes them; `analyze` is called by tests only, so a real server's optimizer has no collected statistics |
| B3 ✔ | FR-QL-006/007, AC-QL-007, query-engine.md | **Implemented 2026-12-23 (PD-804).** A continuation token does not open on another node unless the operator copies `cursor-token.key`; the spec says it does |
| B4 ✔ | FR-QL-001 | **Implemented 2026-12-23 (DEC-065, PD-805), with `SHOW QUERIES`.** `DROP COLLECTION`, `DROP DATABASE`, `ALTER INDEX`, `SHOW …`, `KILL QUERY` parse and do not execute |
| B5 ✔ | AC-AGG-002, PD-247 | **Implemented 2026-12-23.** Large aggregations fail on encrypted stores (no spill); PD-247 already asks for ephemeral-key spill before 1.0 |
| B6 ✔ | AC-OPS-001 | **Implemented 2026-12-23 (PD-806).** Four mandatory metric families missing (Raft proposals, leader ranges, index build progress, TTL deletions) |
| B7 ✔ | NFR-USE-003 | **Implemented 2026-12-23.** `rustegon config reference` and the generated settings page do not exist |

### C. Large items — the owner chooses
| # | Requirement | Gap | Proposal |
|---|---|---|---|
| C1 ✔ | AC-DRV-003, driver model `Behavior.MultiEndpoint` / `TopologyDiscovery` | **Implemented 2026-12-24 (DEC-066, DEC-067).** The model marks endpoint selection, ejection and topology discovery as deferred to M5, never done: several seeds are parsed, only the first reachable one is used. What a driver does when that node dies was not traced | **1.0**: without it high availability stops at the client |
| C2 | AC-GUI-001 | **Nodes and ranges implemented 2026-12-24, read only.** No console screens for nodes, ranges, drain/decommission, upgrade, KEK rotation (REST exists) | **1.0** for nodes and ranges, the rest 1.x |
| C3 | AC-OPS-001, NFR-OBS-001 | **Trace id implemented 2026-12-24.** No OpenTelemetry export; trace ids do not cross nodes unless the client sends one | trace id across nodes in **1.0**, OTLP export 1.x |
| C4 | AC-API-001 | Cluster administration is REST only, no gRPC | amend the criterion: REST is the administration API in 1.0 |
| C5 | NFR-SCAL-001/002/003/005 | 100 nodes, 10 TiB, 50 000 ranges, 20 000 connections never tried; quiescence does not exist (PD-374) | declare the limits measured on the REF machines; the targets move to 1.x |
| C6 ✔ | FR-CMP-002 (SHOULD) | No Raft log or gRPC compression | 1.x |
| C7 | AC-TXN-005, PD-121 | "100 %" of commit outcomes known is not reachable when the record is gone (`RGN-1030`, chosen by the owner in PD-121) | amend the criterion |

## 3. Verification gaps (the function exists)
- **Smaller than asked**: AC-DOC-001 (512 cases, asked 10⁶), AC-DOC-003, AC-IDX-001 (120 documents), AC-QL-007 (50 000 rows, asked > 10⁶), AC-AGG-002 (limits of KiB, never > 100 MiB), AC-CON-004, AC-REP-002 (no 100 GiB run), AC-REP-004 (one sample, p99 asked), AC-EAR-001 (few canaries in backups).
- **Clause untested**: AC-IDX-002 (write stall ≤ 100 ms), AC-IDX-004 (bytes), AC-QL-004 (parameter types objectId, uuid, binary, timestamp, interval), AC-QL-008 (wall clock, range fragments), AC-DOC-004, AC-TXN-003 (implicit multi-document statements), AC-TXN-004, AC-CDC-004 (default interval), AC-REV-001, AC-REP-001 (RF 5), AC-REP-003 and AC-MDC-004 (metric values), AC-BKP-001 (whole-cluster and collection scope, concurrent writers), AC-SEC-001 (`ChangeStreamService/Consume`), AC-SEC-005 (limits over the wire), AC-TLS-001 (port scan), AC-OPS-003 (unhealthy store), AC-OPS-005 (timing from the request, under-replication during the move), AC-OPS-006 (cluster), AC-TTL-001 (DEC-033), AC-CMP-001 (CPU cost), AC-SCH-002 (one case, PD-031), AC-CON-003 (log notice, PD-769).
- **Test that does not check what it says ✔** (**fixed 2026-12-24**): `tc_ear_006_kek_rotates_online_without_rewriting_data` (AC-EAR-003) filters `*.rsst`, but SSTs are `*.sst`: only log segments are compared.
- **To be rerun or extended for the release**: AC-QL-002 and NFR-SEC-004 (fuzzing per RC; no target for RDoc, protobuf, peer frames), AC-GUI-002 (Lighthouse and NVDA predate two redesigns), AC-API-003 (baseline still `api-v1-alpha`, no version matrix), AC-DRV-004 (Node 20), AC-DRV-007 (generated code), NFR-PORT-002 (glibc below 2.34, Windows Server), NFR-PORT-005 (Chromium only), NFR-MNT-002 (coverage never measured), NFR-CMPL-001 (licenses outside Cargo), NFR-CMPL-002, NFR-REL-001/002 (real power loss, PD-024; `sync_commit=false` does not exist), NFR-REL-005/006, NFR-SCAL-004, NFR-USE-002, NFR-MNT-001/005, NFR-PORT-003, AC-INS-001 (owner's MSI smoke), NFR-SEC-005 (signing, PD-782), Linux container gate not run since `30bbfc88`.

## 4. Criteria met or accepted
- **MET (50)**: AC-DOC-002, 005; AC-SCH-001; AC-QL-001, 003, 005, 006; AC-IDX-003, 005; AC-AGG-001, 003; AC-TXN-002, 006, 007, 008; AC-CON-001, 002, 005; AC-MM-002, 003; AC-SHD-001, 002, 003; AC-MDC-001, 002; AC-CDC-001, 002, 003, 005; AC-CNT-001; AC-REV-002; AC-BLK-001, 002; AC-TLS-002, 003; AC-SEC-002, 003; AC-BKP-003, 004, 005, 006; AC-API-002; AC-DRV-001, 002, 005, 006; AC-INS-002, 003, 004; AC-OPS-002. **NFR (5)**: NFR-SEC-003, NFR-MNT-003, NFR-MNT-004, NFR-PORT-004, NFR-USE-001.
- **Accepted deviations**: AC-TXN-001 (DEC-043/044, full run owed in lane CH), AC-EAR-002 (DEC-045, DEC-048), AC-BKP-002 for clusters (DEC-048), AC-OPS-004 (PD-777, DEC-057), NFR-SEC-001 (ADR-034, ADR-036), NFR-PORT-001 (DEC-055, PD-021).
- **MISSING**: AC-TXN-009 (B1), AC-CMP-002 (C6), NFR-SCAL-001, 002, 003, 005 (C5), NFR-REL-005, 006, NFR-MNT-002.
