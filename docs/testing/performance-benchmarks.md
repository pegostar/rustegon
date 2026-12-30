# Performance Benchmarks

> Status: **Definitive** methodology. All values below are **Targets** from [non-functional-requirements.md §2](../requirements/non-functional-requirements.md#2-performance-targets) (BM-STO-01/02 throughput targets derived in §4a, PD-020 decided 2026-11-03). Measured results live only in `bench/results/<date>-<workload>[-<variant>][-<label>]-<env>.json` and only those files may be quoted as "Measured". The first storage measurements (M1) were taken on the provisional reference `dev-win11-x64` (§4b), not on REF-1N.

## 1. Principles
Reproducible (workload definitions versioned in `bench/workloads/*.toml`, fixed seeds, pinned versions), honest (warm-up excluded but reported, coordinated-omission-safe latency measurement with open-loop load generation and HdrHistogram), complete metrics (throughput, p50/p95/p99/p99.9/max latency, CPU, memory RSS, disk read/write bytes & IOPS, network bytes, write/space amplification), comparable (same hardware class REF-*, documented kernel/filesystem/mount options), absolute targets for storage microbenchmarks (no third-party engine baseline: ADR-003 bans third-party storage engines, including as benchmark baselines).

## 2. Harness
- `rustegon-bench` binary: `rustegon-bench run --workload bench/workloads/insert-1k.toml --target cluster.toml --duration 30m --rate 50000 --out bench/results/`.
- Load generators run on separate machines (≥ 2 × 16 vCPU), using the Rust native client (gRPC) for server benchmarks and both drivers for driver-overhead benchmarks (BM-DRV-*).
- Collected: client-side HdrHistograms, server `/metrics` scraped every 5 s, `node_exporter`, `iostat`, `pidstat`.
- Environment manifest: hardware, OS, kernel, FS, Rustegon commit, config diff from defaults, dataset hash.

### 2a. Server benchmarks as built (lane BN, PD-818, PD-819)
`rustegon-bench server --workload bench/workloads/<id>.toml --uri rustegon://… --env <label> --out bench/results/` drives one workload through the Rust driver against nodes that are already running; `scripts/bench-cluster.sh` starts one or three on the dev host. Open loop: operation `n` is due at `start + n / rate` whatever the earlier ones did, and its latency counts from then (coordinated omission included); at most `max_in_flight` are under way, and what could not start in time is reported as `late`. A workload with `stop_on_time` (BM-INS-01, BM-TXN-03) ends with its time and reports the operations it never started as `skipped`. Warm-up is run and reported apart. A result holds the manifest, the workload, the achieved rate, errors by code and p50/p95/p99/p99.9/max per operation kind. **1.0 scope**: all of §4 but BM-FTS-01, BM-VEC-01/02, BM-GEO-01, BM-TS-01 and BM-REP-02 (1.x, DEC-058) and BM-JOIN-01 (`LOOKUP` is FR-JOIN-001, M7b, 1.x by DEC-049: a 1.0 node refuses it with `RGN-1001`). Before the REF machines every figure is provisional and labelled `dev-*`. Beside the workloads of §4 the runner has **BM-SORT-01** (PD-814; no target): `ORDER BY` on a field without an index over 50 000 small documents, every row read back, one at a time. A node with default settings serves one source address 2 000 requests a second and refuses the rest with `RGN-4003` (`rate_limit.request_per_ip_per_sec`): a run above that rate sets it to 0 and says so in its notes. `scripts/bench-linux.sh` runs one node and the runner in a Linux container (`dev-docker-linux-x64`).

Three workloads have a script of their own, each with its contract in its header. **BM-FAIL-01**, `scripts/bench-failover.sh`: kills the leader under 20 inserts a second; a trial's figure is `longest_gap_seconds`, the longest time without a successful write (the largest latency is not it: it also holds writes that hung on the dead node while others already succeeded, and no failed one). **BM-REP-01**, `scripts/bench-replag.sh`: samples `rustegon_range_replication_lag_seconds` of every node under BM-INS-01. The gauge is zero while the follower holds every entry the leader applied, so with one proposal at a time (PD-820) it says little; `match_lag_entries` is reported beside it. **BM-DRV-01**, `scripts/bench-drivers.sh`: the same point reads, one at a time, by the Rust, .NET and Java drivers in turn (`bench/drivers/`, `drivers/rust/examples/point_reads.rs`).

## 3. Datasets
| Name | Description |
|---|---|
| DS-DOC-1K | Synthetic documents ~1 KiB: 12 fields (strings, numbers, nested object, array of 5), `_id` objectId |
| DS-DOC-10K | ~10 KiB documents with larger arrays/text |
| DS-YCSB | YCSB-style 10 fields × 100 B |
| DS-ORDERS | e-commerce orders/customers/products (relations for joins & aggregation), 100 M orders |
| DS-TEXT | Wikipedia abstracts (en/it), 10 M docs |
| DS-VEC | SIFT-1M (128-d), GloVe-100, synthetic 1 M × 768-d (normal) |
| DS-GEO | OSM POIs Europe extract (~50 M points) + admin polygons |
| DS-TS | Synthetic IoT: 100 k devices × 10 metrics × 1 point/10 s |
| DS-WCL | Sensor readings table: partition (sensor, day), 10⁹ rows |
Large-dataset tier: dataset size = 3× cluster RAM to exercise disk paths.

## 4. Workloads and targets

| ID | Workload | Env | Metric | Target |
|---|---|---|---|---|
| BM-STO-01 | Engine random point get (cache miss) | REF-1N | ops/s, p99 | p99 ≤ 120 µs; ≥ 100 000 gets/s with 16 reader threads (§4a) |
| BM-STO-02 | Engine write batches 1 KiB (sequential keys; steady-state variant: random key order, 8 GiB) | REF-1N | MB/s, write amp, batch p99 | WA ≤ 20 at steady state; ≥ 150 MiB/s user bytes sustained incl. compaction; batch-of-16 apply p99 ≤ 500 µs (§4a) |
| BM-STO-03 | Range scan | REF-1N | GB/s | ≥ 1.5 GB/s raw |
| BM-DOC-01 | RDoc encode/decode 1 KiB | 1 core | µs | ≤ 2 µs (NFR-PERF-010) |
| BM-PLAN-01 | Parse, bind and plan of a point, a page and a group-by query, in-memory catalog, rule-based chooser | 1 core | µs | ≤ 100 µs (NFR-PERF-011) |
| BM-INS-01 | Insert DS-DOC-1K, 64 clients, 2 secondary indexes | REF-3N | docs/s sustained 1 h | ≥ 60 000 (NFR-PERF-005) |
| BM-INS-02 | Single insert latency at 50 % load | REF-1N / REF-3N | p99 | ≤ 5 ms / ≤ 8 ms (NFR-PERF-003/004) |
| BM-UPD-01 | Update by `_id` (`SET` 2 fields), uniform | REF-3N | ops/s, p99 | p99 ≤ 8 ms at 50 % |
| BM-DEL-01 | Delete by `_id` | REF-3N | ops/s, p99 | p99 ≤ 8 ms at 50 % |
| BM-READ-01 | Point read linearizable, dataset 3× RAM | REF-3N | reads/s, p99 | ≥ 150 000; p99 ≤ 3 ms (NFR-PERF-002/006) |
| BM-READ-02 | Follower reads (bounded staleness 5 s) | REF-3N | reads/s | ≥ 1.8× BM-READ-01 (Hypothesis) |
| BM-IDX-01 | Secondary index point lookup | REF-1N | p99 | ≤ 2 ms (NFR-PERF-008) |
| BM-QRY-01 | Range query on index, 100 results, sort covered | REF-3N | p99 | ≤ 15 ms |
| BM-QRY-02 | Aggregation (DS-ORDERS group by day, 1 month) | REF-3N | latency | report (no target until M7 baseline) |
| BM-QRY-CAL | Cost model calibration runs | REF-1N | — | produces constants |
| BM-JOIN-01 | LOOKUP orders→customers 1000 orders | REF-3N | p99 | ≤ 30 ms |
| BM-TXN-01 | 4R+4W txn over 2 ranges, low contention | REF-3N | txn/s, p99 | p99 ≤ 20 ms (NFR-PERF-007) |
| BM-TXN-02 | TPC-C-like (NewOrder/Payment mix), 100 warehouses | REF-3N | tpmC, abort % | report; abort rate ≤ 2 % |
| BM-TXN-03 | Contention: Zipf 0.99 hot keys | REF-3N | throughput, abort/retry rate | report; no livelock (progress guaranteed) |
| BM-BLK-01 | `bulkWrite` NON_ATOMIC 10⁶ docs | REF-3N | docs/s | report |
| BM-BLK-02 | Import fast path (SST ingest) | REF-1N | MiB/s | ≥ 250 MiB/s (NFR-PERF-009) |
| BM-REP-01 | Replication throughput & lag under BM-INS-01 | REF-3N | lag p99 | ≤ 100 ms |
| BM-REP-02 | Multi-region commit latency | REF-3R | p99 | ≤ 1.5 × RTT_quorum + 10 ms (NFR-PERF-014) |
| BM-FAIL-01 | Leader kill → first successful write | REF-3N | p99 of 100 trials | ≤ 4.5 s (NFR-PERF-016) |
| BM-SCALE-01 | Throughput at 3, 6, 9 nodes uniform writes | REF-3N ×3 | efficiency | ≥ 87 % (NFR-PERF-015) |
| BM-LOAD-01 | Load 1 TiB into 3 nodes (import) then serve reads | REF-3N | time, read p99 after | report |
| BM-FTS-01 | 2-term query DS-TEXT 10 M | REF-1N | p99 top-10 | ≤ 50 ms (NFR-PERF-013) |
| BM-VEC-01 | ANN k=10 on DS-VEC | REF-1N | recall@10, p99 | ≥ 0.95, ≤ 20 ms (NFR-PERF-012) |
| BM-VEC-02 | ANN under concurrent inserts | REF-1N | index lag p99 | ≤ 1 s |
| BM-GEO-01 | `geo_near` 5 km, 20 results DS-GEO | REF-3N | p99 | ≤ 20 ms |
| BM-TS-01 | Ingest DS-TS + compression ratio | REF-3N | points/s, ratio | ratio ≥ 5× |
| BM-TTL-01 | Expiry of 10⁸ docs/day with foreground load | REF-3N | lag | ≤ 10 min |
| BM-CDC-01 | Change stream throughput & end-to-end latency | REF-3N | events/s, p99 latency | p99 ≤ `closed_ts.target_duration` + 1.5 s (PD-365; events wait for the resolved timestamp, 3 s lag by default, PD-335) |
| BM-DRV-01 | Driver overhead .NET/Java vs native client (point read) | REF-1N | added p99 | ≤ 0.3 ms |
| BM-GUI-01 | GUI FCP / grid FPS | Chrome | ms / fps | ≤ 1.5 s / ≥ 55 fps (NFR-PERF-017) |
| BM-SOAK-01 | 7-day mixed workload 50 % | REF-3N | stability | AC-REL-002 |

## 4a. Storage throughput targets (PD-020, decided 2026-11-03)
The original BM-STO-01/02 throughput targets were relative to a third-party engine, which ADR-003 forbids. They are replaced by absolute targets derived from the end-to-end NFR budgets, so that the engine alone never consumes the budget of the whole request path:

**BM-STO-01 — ≥ 100 000 point gets/s per node (16 reader threads), p99 ≤ 120 µs.**
1. NFR-PERF-006: ≥ 150 000 linearizable point reads/s on REF-3N, uniform keys, dataset 3× RAM.
2. Reads are served by leaseholders, spread evenly over 3 nodes: 50 000 reads/s per node.
3. One document point read = one engine point lookup (MVCC newest-version-≤-ts seek on the primary key).
4. Headroom ×2: the engine lookup is one stage of the read path (gRPC, lease check, MVCC decode, network); requiring the engine alone to sustain twice the node's share keeps it at ≤ 50 % of the per-node read capacity → 100 000 gets/s per node.
5. Concurrency = REF-1N vCPUs (16), measured by `bench/workloads/bm-sto-01-16t.toml`; `bm-sto-01.toml` (one thread) reports the per-get service time. The p99 ≤ 120 µs ("one NVMe read", storage-engine.md §14) is unchanged.

**BM-STO-02 — ≥ 150 MiB/s user bytes sustained (flush + compaction included), WA ≤ 20, batch apply p99 ≤ 500 µs.**
1. NFR-PERF-005 (the insert *throughput* budget; NFR-PERF-003 gives the latency budget): ≥ 60 000 docs/s, 1 KiB, 2 secondary indexes, REF-3N.
2. RF = 3 on 3 nodes: every node applies every write to its engine → 60 000 docs/s per node engine.
3. Engine input per document (transaction-management.md §2–§4; global indexes make the transaction multi-range, so no one-phase fast path): intent write (doc 1 KiB + TxnMeta) + resolution rewrite of the committed version (1 KiB) + 2 index entries written as intent and resolved (4 × ≈ 64 B) + transaction record and `RangeAppliedState` updates (≈ 0.2 KiB) ≈ 2.5 KiB.
4. 60 000 × 2.5 KiB ≈ 146 MiB/s → target **150 MiB/s** user bytes into the engine, sustained, i.e. measured over the whole write phase including the final flush and compaction drain (no headroom factor: NFR-PERF-005 is itself the sustained maximum, not a 50 % load point).
5. NFR-PERF-003 (p99 ≤ 5 ms per single insert incl. majority fsync at 50 % load) is dominated by consensus and fsync; the engine's apply share is capped at 10 % → a 16 × 1 KiB batch applies with **p99 ≤ 500 µs** (time waiting for a `Stop` write condition is reported separately as `stall_seconds`).
6. Write amplification ≤ 20 is measured at steady state: `bench/workloads/bm-sto-02-steady.toml` writes 8 Mi × 1 KiB keys in random order (three levels below L0 with dynamic level sizing); sequential keys (`bm-sto-02.toml`) never overlap and only show the lower bound.

**BM-STO-03** keeps its absolute target (≥ 1.5 GB/s raw).

These targets apply on REF-1N. Results on any other environment are classified against them for information only; a miss on REF-1N needs the §5 analysis (profile, fix in the engine — ADR-003 forbids substitution).

## 4b. Provisional reference environment `dev-win11-x64` (owner decision 2026-11-03)
Until a REF-1N machine is available, M1 storage benchmarks run on the development machine, labelled `dev-win11-x64`; REF-1N stays the formal reference and BM-STO-* must be re-measured there (PD-020, PROGRESS Known Issues). Every result embeds its host manifest (`environment.host`, written by `scripts/bench-host.ps1`): CPU model and cores, RAM, OS build, data volume file system, disk model/bus, power plan and AC state, toolchain. Run with `scripts/bench-storage.ps1` (clean tree, release build, 3 repetitions, fresh store per run). Known deviations from REF-1N: Windows 11 + NTFS instead of Linux + ext4/XFS; a laptop CPU (12 cores / 24 threads) with dynamic clocks; 1 GiB datasets fit in the OS page cache, so BM-STO-01 "cache miss" means the engine block cache is disabled, not a device read (O_DIRECT is PD-007).

## 4c. BM-BLK-02 payload (PD-334, decided 2026-12-01, DEC-031)
The BM-BLK-02 workload writes 1 KiB documents whose payload is one repeated character and compresses about 30:1: 64 GiB of documents are about 2 GiB of LZ4 staging files, so the benchmark measures the CPU cost of the import (encode, sort, merge, compress, checksum), not the disk. The owner decided that **this workload as defined is what NFR-PERF-009 means**. Results on the provisional reference `dev-win11-x64` (§4b), commit `6f7f346`, after lane FP: 544.7 / 551.5 / 552.2 MiB/s (median 551.5; `bench/results/2026-12-01-bm-blk-02-fp-r{1,2,3}-dev-win11-x64.json`) against ≥ 250 MiB/s: **Met** on this environment; before lane FP 139–156 MiB/s (`2026-12-01-bm-blk-02-r{1,2,3}-dev-win11-x64.json`). REF-1N stays the formal reference and the run is repeated there.

The incompressible variant (workload key `random_payload = true`) writes every byte three times (run, sideloaded file, copy into the store) and is disk bound; it is reported next to BM-BLK-02 for information and has no target. No result of it is recorded in `bench/results/` yet. Numbers of `dev-win11-x64` compare only within one session: the same binary ran the same 8 GiB workload at two speeds on the same day (PD-334, cause not found).

## 5. Acceptance procedure
1. Run on dedicated hardware, 3 repetitions; report median of runs and worst p99.
2. Compare against target; classify **Met**, **Missed (<10 %)**, **Missed**.
3. Missed targets require an analysis (profile flamegraphs, bottleneck hypothesis) and a decision (accept for release with note / fix / change target via ADR).
4. Publish `bench/results/summary-<version>.md` generated from JSON (never hand-written numbers).
