# Non-Functional Requirements

> Status: **Definitive** for requirements; all numeric performance values are **Targets** (not measured). They are verified only by the benchmark suite in [performance-benchmarks.md](../testing/performance-benchmarks.md) on the reference hardware defined there. Until measured, no document may present them as achieved.

## 1. Reference environments

| Name | Definition |
|---|---|
| **REF-1N** | 1 node: 16 vCPU (x86-64, AVX2), 64 GiB RAM, 1× NVMe SSD ≥ 1 TB (≥ 500k random 4K read IOPS), Linux kernel ≥ 6.1, ext4/XFS. |
| **REF-3N** | 3 × REF-1N in one zone, 25 Gbit/s network, RTT ≤ 0.3 ms. |
| **REF-3R** | 3 × REF-1N in 3 regions with emulated RTT 30 ms between each pair (tc netem). |
| **Load profile "50 %"** | Offered load = 50 % of the maximum throughput measured for that workload on that environment. |

## 2. Performance (Targets)

| ID | Requirement | Env | Target |
|---|---|---|---|
| NFR-PERF-001 | Point read by `_id` (1 KiB doc), linearizable | REF-1N, 50 % | p50 ≤ 0.3 ms, p99 ≤ 2 ms |
| NFR-PERF-002 | Point read by `_id`, linearizable | REF-3N, 50 % | p99 ≤ 3 ms |
| NFR-PERF-003 | Single-doc insert (1 KiB), majority, fsync | REF-1N, 50 % | p99 ≤ 5 ms |
| NFR-PERF-004 | Single-doc insert, majority | REF-3N, 50 % | p99 ≤ 8 ms |
| NFR-PERF-005 | Insert throughput, 1 KiB docs, 64 clients, 2 secondary indexes | REF-3N | ≥ 60 000 docs/s sustained 1 h |
| NFR-PERF-006 | Point read throughput, uniform keys, dataset 3× RAM | REF-3N | ≥ 150 000 reads/s |
| NFR-PERF-007 | Multi-doc txn (4 reads + 4 writes, 2 ranges), low contention | REF-3N, 50 % | p99 ≤ 20 ms |
| NFR-PERF-008 | Secondary index point lookup | REF-1N, 50 % | p99 ≤ 2 ms |
| NFR-PERF-009 | Bulk import fast path, 1 KiB docs | REF-1N | ≥ 250 MiB/s |
| NFR-PERF-010 | RDoc encode/decode 1 KiB doc | single core | ≤ 2 µs each |
| NFR-PERF-011 | Parse + plan (plan cache miss) typical query | single core | ≤ 100 µs |
| NFR-PERF-012 | Vector k=10 ANN, 1 M × 768-dim, ef=64 | REF-1N | p99 ≤ 20 ms, recall@10 ≥ 0.95 |
| NFR-PERF-013 | Full-text 2-term query, 10 M docs corpus | REF-1N | p99 ≤ 50 ms top-10 |
| NFR-PERF-014 | Commit latency, region survival | REF-3R | p99 ≤ 1.5 × RTT_quorum + 10 ms |
| NFR-PERF-015 | Linear scalability: throughput 3 → 9 nodes on uniform write workload | REF-3N ×3 | ≥ 2.6× (≥ 87 % efficiency) |
| NFR-PERF-016 | Leaseholder failover time (kill -9 leader) | REF-3N | p99 ≤ 4.5 s to first successful write |
| NFR-PERF-017 | GUI first contentful paint over LAN | Chrome stable, REF-1N | ≤ 1.5 s; document grid of 1000 rows scroll at 60 fps |

## 3. Scalability and limits

| ID | Requirement |
|---|---|
| NFR-SCAL-001 | Cluster size: supported and tested up to 100 nodes; architectural limit not lower than 1000 nodes (Hypothesis, to be validated by simulation). |
| NFR-SCAL-002 | Data per node: up to 10 TiB on NVMe with default settings. |
| NFR-SCAL-003 | Ranges per node: up to 50 000 with quiescent Raft groups (inactive ranges stop heartbeating). |
| NFR-SCAL-004 | Databases per cluster ≤ 10 000; collections per database ≤ 10 000; indexes per collection ≤ 64. |
| NFR-SCAL-005 | Concurrent client connections per node ≥ 20 000 (HTTP/2 multiplexed streams ≥ 100 per connection). |

## 4. Reliability and durability

| ID | Requirement |
|---|---|
| NFR-REL-001 | Zero loss of acknowledged writes under: any minority of replica failures per range, process crash, OS crash, power loss (with drives honouring flush), network partitions. |
| NFR-REL-002 | Single-node mode with `sync_commit=true` (default): zero loss of acknowledged writes on process or power loss. With `sync_commit=false` (opt-in) loss window ≤ `group_commit_interval` (default 2 ms) is documented. |
| NFR-REL-003 | Every on-disk block and log record has a checksum (xxh3-64 for non-encrypted, GCM tag when encrypted); corruption is detected on read, reported (`RGN-5002`), and the replica is quarantined and rebuilt from peers in cluster mode. |
| NFR-REL-004 | Disk-full: node stops accepting writes at `storage.min_free_space` (default 5 % or 10 GiB) and remains readable; never corrupts data. |
| NFR-REL-005 | Availability Target: 99.99 % for a 3-zone deployment with RF=3 excluding planned operator errors (Target; measured over long-run tests). |
| NFR-REL-006 | Recovery time after crash of a node holding 1 TiB: ready for reads within 60 s (Target). |

## 5. Security

| ID | Requirement |
|---|---|
| NFR-SEC-001 | Secure by default: TLS on, authentication on, no default credentials, minimal privileges for built-in service accounts. |
| NFR-SEC-002 | Dependencies scanned by `cargo audit`/`cargo deny`, `npm audit`, osv.dev (Java, PD-798), `dotnet list package --vulnerable` in CI; high/critical advisories block release. |
| NFR-SEC-003 | Passwords never logged; secrets redacted in logs, diagnostics and config dumps (tested). |
| NFR-SEC-004 | Fuzzing of all network-facing parsers (protobuf handlers, RGQL parser, JSON, RDoc) runs ≥ 1 CPU-hour per release candidate without crash. |
| NFR-SEC-005 | Release artifacts are signed (Sigstore cosign for images, Authenticode for MSI, GPG for DEB/RPM repos) and ship an SBOM (CycloneDX). |

## 6. Maintainability and code quality

| ID | Requirement |
|---|---|
| NFR-MNT-001 | Rust: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` clean; `unsafe` only in modules listed in [coding-standards.md §3.4](../implementation/coding-standards.md#34-unsafe-code), each block with a `// SAFETY:` comment. |
| NFR-MNT-002 | Line coverage ≥ 80 % for `rustegon-storage`, `rustegon-mvcc`, `rustegon-txn`, `rustegon-raft` integration; ≥ 70 % for other crates; ≥ 80 % for drivers; ≥ 70 % for GUI. |
| NFR-MNT-003 | All public Rust items documented (`#![warn(missing_docs)]`). |
| NFR-MNT-004 | On-disk formats are versioned; every format change ships a migration and a compatibility test. |
| NFR-MNT-005 | All code and comments in English. |

## 7. Portability

| ID | Requirement |
|---|---|
| NFR-PORT-001 | *2026-12-21, owner (DEC-055 (4)): 1.0 is x86_64 only; `aarch64-unknown-linux-gnu` returns to Tier 1 after 1.0.* Server targets: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-pc-windows-msvc` (Tier 1, CI-tested); `aarch64-apple-darwin` for development only (Tier 2, no production support). |
| NFR-PORT-002 | Linux: glibc ≥ 2.31 (Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 8+). Windows: Server 2019+, Windows 10/11 (dev). |
| NFR-PORT-003 | Pure-Rust dependency graph preferred; no C++ toolchain required to build the server (ADR-003). |
| NFR-PORT-004 | .NET driver targets `net10.0`; Java driver baseline Java 21 (tested on 21 and 25). DEC-020 (closes PD-004). |
| NFR-PORT-005 | GUI supports the last two versions of Chrome, Edge, Firefox, Safari. |

## 8. Usability and operability

| ID | Requirement |
|---|---|
| NFR-USE-001 | A first-time user can install, initialize and open the GUI on a single node in ≤ 10 minutes following [docker.md](../deployment/docker.md) or the OS guides (verified by scripted walk-through test). |
| NFR-USE-002 | Every error returned to clients has a stable code, a human-readable message, and, where applicable, a remediation hint. |
| NFR-USE-003 | All tunables have documented defaults; the server starts with zero configuration besides data directory and init. |
| NFR-OBS-001 | Every request carries a trace id propagated across nodes; slow-query log threshold default 100 ms. |

## 9. Compliance

| ID | Requirement |
|---|---|
| NFR-CMPL-001 | License Apache-2.0; all dependencies must be license-compatible (allowlist: Apache-2.0, MIT, BSD-2/3, ISC, Zlib, Unicode-3.0, MPL-2.0 file-level only), enforced by `cargo deny` and equivalent tools. |
| NFR-CMPL-002 | Support for data subject deletion: deleting a document must eventually purge it from MVCC history, revisions (if `purgeOnDelete`), and CDC retention; backups are governed by backup retention (documented). |
