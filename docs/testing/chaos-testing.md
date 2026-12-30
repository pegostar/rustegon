# Chaos and Resilience Testing

> Status: **Definitive**. Complements deterministic simulation (testing-strategy §3) with real-process, real-network, real-disk fault injection.

## 1. Tooling
- Cluster under test: 5 nodes (VMs or containers with dedicated volumes), plus 3-region variant with `tc netem`.
- Fault injectors: process (`kill -9`, `SIGSTOP/SIGCONT`), network (`iptables` partitions, `tc netem` delay/loss/reorder, toxiproxy for client links), clock (`libfaketime` or `chronyd` offset manipulation within container namespaces / VM), disk (`dm-flakey`/`dm-delay` on Linux for I/O errors, latency, dropped writes; LD_PRELOAD fsync failure shim), resource (cgroups CPU/memory throttling, disk fill).
- Workloads with checkers: register (WGL linearizability, Porcupine's algorithm, DEC-034), bank (invariant), list-append (Elle), index-consistency, CDC completeness, TTL visibility.
- Orchestrator: `tests/chaos/runner` (Rust) — schedules nemesis, records histories (JSON), runs checkers, produces report.

## 2. Safety vs liveness
**Safety** violations (lost acknowledged writes, anomalies, index/base mismatch, divergent replicas, CDC gaps) fail the campaign. **Liveness** expectations (recovery within bounds) are measured and reported; repeated misses become bugs.

## 3. Campaign scenarios

| ID | Scenario | Expected safety | Expected liveness |
|---|---|---|---|
| TC-CHAOS-001 | Kill random node every 60 s, restart after 30 s | No violations | Writes resume ≤ 10 s |
| TC-CHAOS-002 | Majority/minority partition (2|3), heal after 2 min | Minority makes no progress; no violations | Majority serves within 10 s |
| TC-CHAOS-003 | Bridge partition (A sees B,C; D,E isolated from A) | No violations | Leaders re-elected appropriately |
| TC-CHAOS-004 | Flapping network (partition on/off every 5 s) | No violations | Bounded unavailability; no term explosion (pre-vote) |
| TC-CHAOS-005 | Process pause (SIGSTOP 20 s) of leaseholders (GC-pause simulation) | No stale reads after resume (lease safety) | Leases move |
| TC-CHAOS-006 | Clock skew 300 ms (below 80 % of max offset, where the monitor stops the node) on one node | No violations | — |
| TC-CHAOS-007 | Clock skew 800 ms (> max offset) | Node self-terminates; no violations | Cluster continues |
| TC-CHAOS-008 | Packet loss 5 % + 50 ms jitter all links | No violations | Throughput degradation reported |
| TC-CHAOS-009 | Slow disk (dm-delay 200 ms) on one node | No violations | Leases move away (slow node detection) |
| TC-CHAOS-010 | I/O errors on reads (dm-flakey) | Corruption detected, replica rebuilt | Range available via others |
| TC-CHAOS-011 | fsync failure injection | Process exits (fsync rule); no corruption on restart | Recovery ≤ 60 s |
| TC-CHAOS-012 | Disk full on one node | Writes rejected on that store; no corruption | Rebalancing away from full store |
| TC-CHAOS-013 | Bit-flip in SST file at rest (`tc_chaos_013_*`, in the gate) | Detected on read; replica quarantined and rebuilt | — |
| TC-CHAOS-014 | Power-loss simulation (VM hard reset of all nodes simultaneously) | All acknowledged writes present after restart | Cluster ready ≤ 2 min |
| TC-CHAOS-015 | Rolling restart during heavy schema changes (index builds) | Index == base | Builds resume |
| TC-CHAOS-016 | Node decommission + concurrent kill of another node | No violations, no under-replication beyond one replica | — |
| TC-CHAOS-017 | Region kill in 3-region cluster (region survival) | No violations | Writes resume ≤ 15 s |
| TC-CHAOS-018 | XDC link partition 1 h then heal (active-active, all policies) | Convergence | Lag drains |
| TC-CHAOS-019 | Memory pressure (cgroup limit 150 % of the sum of the configured bounds, DEC-072, PD-816; 80 % before) | No crash due to OOM in accounted paths (admission control) | Degraded throughput |
| TC-CHAOS-020 | Client-side faults: drivers with toxiproxy (resets, latency) during txns | Commit outcome always resolved correctly | Driver retries succeed |

**1.0 scope (DEC-058)**: TC-CHAOS-017 belongs to M10b (1.x); TC-CHAOS-018 runs active-passive in 1.0.

## 4. Schedule
Weekly full campaign (8 h); pre-release 48 h campaign + 7-day soak (BM-SOAK-01). Every found issue becomes a deterministic simulation regression where reproducible.

## 5. Recovery procedures validated
Node replacement (unsafe quorum recovery is 1.x, DEC-069), restore from backup into new cluster, XDC failover — each scripted and executed in the campaign (TC-CHAOS-016…018 + backup-restore §9).

## 6. M5 long runs (owner)
Three runs prepared for the M5 and M8a exits (M5 lane LR, PD-430, PD-431). None runs in the suite at full size; each was smoked for a few minutes on the dev host (Windows 11, 24 cores) on 2026-12-02. Run them from a clean tree on the commit to be tagged; durations are estimates from the smoke timings, not results.

| Run | Command | Expected duration (dev host) | Passes when |
|---|---|---|---|
| AC-CNT-001 at acceptance size (64 clients × 10⁴ increments) | `RGN_CNT_001_CLIENTS=64 RGN_CNT_001_INCREMENTS=10000 cargo nextest run --release -p rustegon-sim --test counters tc_cnt_001 --no-capture` | ≈ 3–10 min after the release build (64 × 200 took 3.7 s, 64 × 1000 took 19 s: ≈ 3 300 increments/s, linear so far) | the final value is exactly 64 × 10⁴ × 3, no abort, no restart, 640 000 commits; the output line `AC-CNT-001: 64 clients x 10000 increments` is the evidence of the scale |
| M5 simulation campaign, seeds 1…10⁴ (PD-431) | `bash scripts/sim-campaign.sh --seeds 10000` (Git Bash; output `target/sim-campaign/m5/`) | ≈ 12 h: 6.4 s of one process per seed over the 38 configuration × level pairs, 1.5 times faster in parallel on this host (20 seeds of every pair took 80–105 s at 8, 12 and 22 jobs alike) | `summary.txt` ends with `PASSED`; an interrupted run resumes with the same command; the first failure stops it and prints the simulator's `reproduce:` line (or, after a crash without one, the single failing seed) |
| M5 real-process chaos run (PD-430) | `RGN_CHAOS_SECS=3600 cargo test --release -p rustegond --test cluster tc_chaos_m5 -- --ignored --nocapture` (optional `RGN_CHAOS_SEED`, `RGN_CHAOS_INTERVAL_SECS`, default 1 and 15) | `RGN_CHAOS_SECS` + ≈ 1 min (setup, final reads, checks) | WGL finds every register linearizable (none undecided) and Elle finds no anomaly at strict serializability; the last lines print the faults injected, acknowledged / indeterminate writes, reads, and the longest gap between acknowledged writes (liveness, reported only, §2) |

**Simulation campaign** (`scripts/sim-campaign.sh`): the configurations are the M5 tests of `crates/rustegon-sim/tests/workload.rs` (three replicas without and with faults, failover, bank, snapshot, membership, leader transfer, learner promotion, whole-disk loss, leases, closed timestamps), each at the isolation levels its test uses; `--list` prints the chunks, `--only NAME` runs one configuration, `--start` / `--seeds` / `--chunk` / `--jobs` / `--out` as in the script header. Chunks are recorded in `chunks.tsv`; a resumed run must be on the same commit. Panics printed by raft-rs on a simulated crash (`simulated crash: file system halted`) are injected faults, not failures.

**Chaos run** (`bins/rustegond/tests/cluster.rs`, `chaos::tc_chaos_m5_three_rustegond_nodes_under_kills_partitions_and_disk_loss`): three `rustegond` processes (cluster `init` + two `join`ed voters) whose peer links go through cuttable TCP proxies of the test, four clients doing single-register upserts of unique values and linearizable reads through any node, one fault at a time from a seeded nemesis: kill + restart 10 s later (TC-CHAOS-001), kill of the node that acknowledged the last write, a node isolated from its peers for 20 s (TC-CHAOS-002 as 1|2) or flapping every 2 s (TC-CHAOS-004), whole-disk loss (kill, removal through the membership API, wipe, a spare node id joins and is promoted: AC-REP-001 with the PD-351 procedure, up to 3 times). **Not covered on one Windows host (PD-430):** process pause (TC-CHAOS-005), clock skew (TC-CHAOS-006/007), packet loss and delay (TC-CHAOS-008), disk faults (TC-CHAOS-009…013), five nodes; sessions last at most 24 h (`session_absolute_timeout_secs` default), so a run of 24 h or more needs a re-login the harness does not do.

## 7. Linux campaigns (M15 lane CH)
`scripts/chaos-linux.sh` runs the campaigns of `bins/rustegond/tests/cluster.rs` (`mod chaos`) in one container, release build, with faults a Windows host cannot make. It needs Docker only; the kernel of Docker Desktop is enough.

| Run | Nodes and checks | Faults |
|---|---|---|
| `clock` | three; every acknowledged write present after the node returns | TC-CHAOS-007: one clock jumps 800 ms |
| `slow` | three; the leases leave and return | TC-CHAOS-009: 40 ms more per I/O on one node, about 170 ms per sync (ADR-055) |
| `reads` | three; every document read through another node | TC-CHAOS-010: the disk of a leaseholder fails every read, block cache off, page cache dropped |
| `xdc [SECONDS]` | two clusters of one node | TC-CHAOS-018: the link of an XDC stream is cut while the source goes on |
| `memory [SECONDS]` | three; every acknowledged write present, nobody killed | TC-CHAOS-019: large writes, sorts, open cursors under a memory limit |
| `registers [SECONDS] [SEED]` | three; WGL and Elle over registers | kill, partition, flap, minority on its own side (002), bridge (003), 20 s pause (005), clock ±300 ms and back (006), 5 % loss with 25 ± 25 ms delay each way on one node or on all links (008) |
| `disks [SECONDS] [SEED]` | the same, each node on a virtual disk of its own; privileged container | 200 ms per I/O (009), volume full to 8 MiB (012), failed writes (011: exit code 3 required), failed reads (010), every node losing power at once with what was not synced (014) |
| `elle [SECONDS] [SEED]` | five, RF 3, serializable transactions over several ranges | those of `registers` |

How the faults are made: `libfaketime` moves the wall clock of one process and leaves its monotonic clock alone; `tc netem` on the container's `lo`, filtered by peer port, and the run fails if no packet was dropped; `SIGSTOP`; device-mapper targets `delay`, `flakey`, `error`. Power loss freezes the devices before the processes are killed, so no sync can end afterwards, and then fails what the page cache still held. **Not covered**: a drive that lies about its own cache (PD-024). TC-CHAOS-015 and 016 are ordinary tests on real processes (`tc_chaos_015_*`, `tc_chaos_016_*`, any host); TC-CHAOS-018 is `chaos::tc_chaos_018_*` (`RGN_CHAOS_SECS=3600`); TC-CHAOS-019 puts every node in a cgroup of its own; TC-CHAOS-020 is `scripts/chaos-drivers.sh [SECONDS] [SEED]`, on the host: a program per driver, through proxies that reset connections, lose answers and add delay.

**Results, 2026-12-24** (dev host, Docker Desktop, logs in `lane-logs/ch1-*.log`, `ch2-*.log`): `clock` passed, the node left 1.9 s after the jump. One hour of `registers`, seed 11: 132 faults of 11 kinds, 270 464 operations linearizable, longest gap between writes 6.0 s. One hour of `elle`, seed 11, at the same time: 132 faults, 59 564 transactions committed, 1 907 indeterminate, no anomaly at SERIALIZABLE nor at strict serializability, longest gap 11.7 s: **AC-TXN-001 is met in full** (DEC-044). Both ran side by side, so the gaps are upper bounds. `disks`, 110 s per fault: all passed, among them seven power losses of all three nodes. `slow`: found slow after 58 s, no lease after 71 s, leases back after 298 s, slowest write meanwhile 1.2 s. `reads`: the node met the error in a Raft pass and left with code 3 (ADR-053), every document stayed readable, slowest read 3.1 s.

**Results, 2026-12-25** (same host, commit `01f442e5` unless said): `disks 1800 5` passed: 63 faults of 6 kinds, 58 751 operations linearizable, Elle clean, longest gap between acknowledged writes 30.8 s (its fault is not established). `slow` passed: no lease with the slow node 105 s after the disk slowed down; one had come back 0.7 s after it was found slow, inside the window of ADR-055 note 6. `reads` passed, slowest read 2.2 s. `xdc 3600` passed. **TC-CHAOS-020** passed for the six drivers in 60 s with 18 resets, 10 losses of the answers and 16 slow links: 1 327 transactions committed, 92 failed, none unknown, none half applied, applied twice or told wrongly; it found that the Rust driver called a lost connection `RGN-5001` (fixed). **TC-CHAOS-019** found PD-814 (fixed) and PD-815 (open).

**TC-CHAOS-019 after DEC-072** (glibc with two arenas, `lane-logs/ch3-019-*.log`): without a tight limit a node under every load settles at 2 552 MiB after 10 minutes and 2 549 after 25, 127 % of the 2 016 MiB of its bounds; at a limit of 125 % it passed 10 minutes with 18 MiB to spare, so the test runs at 150 %. Since DEC-078 the node has three arenas: over 10 minutes its largest anonymous memory was 2 511, 2 674 and 2 736 MiB (125 to 136 %; the last on the product build), and with four it was killed (PD-822). `scripts/chaos-campaign.sh [HOURS] [SLICE_SECONDS]` runs the campaigns in turn in two lanes (CH4); smoked for five minutes, four runs, all passed. **The 27 % (PD-816 (c), lane BN, 2026-12-27)**: the memory is all in the two glibc arenas, and with the counting allocator the live heap of the node under load is 1 244–1 660 MiB, below the 2 016 MiB of the bounds: the excess is memory freed and kept by glibc, not memory the bounds fail to count (`lane-logs/evidence/bn2-pd816/`; PD-822).

**ADR-055 after PD-817** (DEC-073, `lane-logs/ch2-slow-7.log`): `slow` with the strict check, no lease back at any time: slow after 60 s, no lease after 71 s, leases back after 294 s, slowest write 0.6 s. Every log slow on three nodes (`tc_chaos_009_no_lease_moves_*`, Linux, six copies side by side): 18 of 18, against 11 of 12 and 17 of 18 before.
