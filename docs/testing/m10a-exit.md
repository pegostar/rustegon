# M10a exit evidence — consistency levels, write concerns, localities, XDC active-passive

> 2026-12-17, for the owner's review. Exit items from [development-phases.md](../implementation/development-phases.md) (M10a **Exit**, *Provisional, PD-766*): TC-CON-001…007, TC-CON-008…012 for `async_cross_dc`, TC-MDC-001, TC-MDC-005/006; AC-CON-001…005, AC-MDC-001, AC-MDC-004 (active-passive). Requirements: FR-CON-001/002/003/005, FR-MDC-001, FR-MDC-002 (`zone`), FR-MDC-004 (active-passive).
> Every status below comes from gate runs of `bash scripts/ci-local.sh --no-docker` in the clean worktree `../rustegon-gate` on the Windows 11 host `dev-win11-x64`, and from the lane runs named in each row (logs under `gate-logs/` and `lane-logs/`). Nothing is copied from runs before M10a, except where a row says so.

## Status

**All exit items have passing tests.** Open points, listed under "Gaps", are for the owner to accept or to send back; none of them weakens a durability or isolation guarantee.

## Gate runs

| Lane | Commit | Log | Result |
|---|---|---|---|
| RC (read consistency, causality tokens) | `da0d2e31` | `gate-m10a-rc-10.log` | green at the 10th run (runs 1–9 and their causes: PROGRESS item 56) |
| WC (write concern `all`, aliases) | `e872d12f` | `gate-m10a-wc-4.log` | green at the 4th run (PROGRESS item 58) |
| PD-773 (co-location backoff) | `a68a2461` | `gate-pd773-2.log` | green at the 2nd run (run 1: the known `fr_rep_004_range_1_failover_*` pause) |
| LZ (localities, `survival_goal`) | `40a87b47` | `gate-m10a-lz-1.log` | green at the 1st run: nextest 2135 passed, 3 skipped |
| XA (XDC active-passive) | `ae7e505b` | `gate-m10a-xa-1.log` | green at the 1st run: nextest 2145 passed (32 slow), 3 skipped; drivers .NET/Java 21+25/Node/Python/Go/Rust, AC-DRV-003; GUI, Playwright; dist; MSI + TC-INS-011 |
| exit (applied-report resend, driver specs) | `88662fb1` | `gate-m10a-exit-1.log`, `gate-m10a-exit-2.log` | green at the 2nd run (see "Final gate") |

Each gate run covers: fmt, clippy `-D warnings`, nextest `--workspace --all-features --profile ci`, doctest, rustdoc, `cargo deny`, `cargo audit`, buf lint/breaking, oasdiff, the six drivers, AC-DRV-003, GUI lint/unit/build, Playwright, TC-INS-009, MSI + TC-INS-011. **Not run** in any of them: the Docker emulator steps, Linux containers and packages, `rustegon-sim --seeds 200 --workload all`.

## Exit table

`crate::binary` names an integration-test binary; `rustegond::cluster` tests start real `rustegond` processes.

| Exit item | What proves it | Tests | Status |
|---|---|---|---|
| TC-CON-001 (AC-CON-001) WGL linearizability | registers under leader kills, WGL and Elle (mapped in consistency.md §8) | `rustegon-sim` `tc_rep_001_rw_register_linearizable_under_leader_kills_with_failover`, `tc_rep_001_wgl_*` | pass (M5 tests, rerun in every gate) |
| TC-CON-002 (AC-CON-001) staleness bounds | bounded and follower reads on the last node of three | `rustegond::cluster` `tc_con_002_staleness_bounds_and_follower_reads_without_a_quorum`; server `fr_con_001_*` | pass |
| TC-CON-003 (AC-CON-005) session guarantees | sessions through random gateways | `rustegond::cluster` `tc_con_003_session_through_random_gateways_keeps_the_session_guarantees` | pass (mutant "session ignores the token" killed) |
| TC-CON-004 (AC-CON-003) aliases | REST and server mapping of the eight aliases | `rustegon-server` `tc_con_004_cassandra_aliases_map_as_consistency_md_section_4`; drivers' mapping unit tests | pass |
| TC-CON-005 (AC-CON-002) `all` and `RGN-3006 committed=true` | three processes; reports over peer wire v3; full resend every second | `rustegond::cluster` `tc_con_005_write_concern_all_waits_for_every_voter_then_reports_committed`; `rustegon-cluster::peer_transport` `tc_con_005_voters_report_their_applied_index_over_peer_wire_version_3` | pass (5 mutants killed in lanes WC and exit) |
| TC-CON-006 (AC-CON-001) no partial transaction in follower reads | 10 645 follower reads across two ranges | `rustegon-engine` `tc_con_006_follower_reads_never_observe_a_partial_transaction_across_ranges` | pass |
| TC-CON-007 uncertainty restarts with skewed clocks | mapped in consistency.md §8 | `tc_txn_009_*` | pass (M5/M6 tests) |
| TC-CON-008 `async_cross_dc` acknowledged at the local commit | a write with `ASYNC_CROSS_DC` on the source of a stream | `rustegond::cluster` `tc_mdc_006_xdc_stream_bootstraps_follows_and_fails_over_at_a_consistent_cut` | pass |
| TC-CON-009 default concern of an XDC source is `async_cross_dc` | no concern and `ASYNC_CROSS_DC` accepted on a source | `rustegon-server::grpc_data` `tc_con_009_011_xdc_write_concerns_on_plain_and_source_databases` | pass (mutant killed) |
| TC-CON-010 `local_dc_majority`/`sync_cross_dc` refused until M10b | `RGN-1001`, on a source too | same test | pass |
| TC-CON-011 XDC concern on a non-XDC database refused | `RGN-1001` | same test | pass |
| TC-CON-012 an acknowledged `async_cross_dc` write reaches the target | the write is read on the target | `tc_mdc_006_*` | pass |
| TC-MDC-001 (AC-MDC-001) one voter per zone, a zone down keeps serving | six `rustegond` in three zones, RF 3, zone `c` killed; a `cluster.localities` entry overrides a node's record; a bad `node.locality` is refused at start | `rustegond::cluster` `tc_mdc_001_six_nodes_in_three_zones_one_voter_per_zone_survive_a_zone`, `tc_mdc_001_cluster_localities_entry_overrides_the_nodes_record`, `tc_mdc_001_malformed_node_locality_is_refused_at_start`; `allocator::tests::tc_mdc_001_a_voter_moves_to_a_missing_zone` | pass (mutants "records ignored", "record over the override", "no limit check" killed; "no rule 4b" killed by the unit test only) |
| TC-MDC-005 (AC-MDC-004) RPO metric vs a probe | lag reported 3.2 s against a probe measured at 4.2 s (bound: lag ≤ probe + 2 s); `rustegon_xdc_lag_seconds{stream}` exported | `tc_mdc_006_*` | pass |
| TC-MDC-006 (AC-MDC-004) failover under load at a consistent cut | two-document transactions on the source during the failover: 215 pairs written, 33 on the target, none split; the cut equals the stream's frontier; the target then takes writes | `tc_mdc_006_*`; engine `adr_049_steps_copy_a_database_and_the_failover_reports_the_cut` (a step committed after the failover is refused) | pass |
| AC-CON-004 a leader killed right after the ack loses nothing | — | `rustegon-sim` `tc_rep_002_*` (M5) | pass in every gate; the 10⁴ trials are the simulator's seeds, not rerun for M10a |
| FR-MDC-002 `zone` survival goal | option `survival_goal`, `region` refused | `rustegon-server::grpc_data` `tc_mdc_002_survival_goal_zone_accepted_region_refused`; catalog format 3 fixtures | pass |

## Gaps for the owner

1. **Drivers**: the `Session`/`Snapshot` levels and the eight aliases are tested in each driver by unit tests of the mapping only; no driver test runs them against a live server (the server side is tested above). The shared conformance suite (AC-DRV-003) has no case for them: adding one needs the six runners to accept a per-operation read consistency.
2. **XDC scope (ADR-049 "Consequences")**: documents only (no counters, no TTL reason keys); collections appear on the target by name with their first document, indexes are the target's own; the target's `_rev`/`_updatedAt` are its own; one stream at a time per target node; source addresses are `IP:port`; gRPC and CLI only (no REST, no GUI); `xdc.max_retention` (24 h) and `xdc.poll_interval_ms` (1 s) are constants, not configuration keys; a target database's own TTL deletes are fenced (the source's deletes arrive by the stream), not tested; `DropStream` makes the target writable again.
3. **XDC tests**: one process run of `tc_mdc_006_*` per lane run and gate (no repeated runs, no chaos); the consistent cut is also checked at the engine level; no mutant was run against the process test itself (the engine-level ones were).
4. **Localities**: not in gossip or `Join`, not shown by `GET /api/v1/cluster/members`; `survival_goal` has no `ALTER DATABASE` and is not in the logical dump (only `zone` exists until M10b).
5. **Load-sensitive test seen during M10a** (not classified as a regression): `fr_con_004_new_leader_with_a_lagging_clock_reads_the_acknowledged_write` failed once in a lane run under parallel load ("gave up waiting for node 2 to serve"), passed 3/3 alone and in every gate; not compared with the pre-M10a base `3bb78122`. The known intermittents (`fr_rep_004_range_1_failover_*`, `tc_rep_006_*`, `tc_bkp_006`) did not block an M10a gate after the PD-773 run.
6. **Process note**: during the XA gate run one test build ran in the main worktree, against the rule of not compiling elsewhere while a gate runs; that gate passed at the first run.

## Final gate

| Run | Result |
|---|---|
| `gate-m10a-exit-1.log` on `88662fb1` (exit 100) | nextest 2144 passed, **1 failed**: `rustegon-engine` `fr_con_004_new_leader_with_a_lagging_clock_reads_the_acknowledged_write` ("gave up waiting for node 2 to serve" after 60 s; it takes about 1 s in every other M10a gate) |
| after it, on the main worktree | the `rustegon-engine` suite 3 × 70/70; a stress of the 39 `embedded::cluster` tests in parallel, 6 iterations: 234/234, the test never blocked |
| `gate-m10a-exit-2.log` on `88662fb1` (exit 0) | green: nextest **2145 passed (33 slow), 3 skipped** (the test 1.29 s); doctest, rustdoc, deny, audit, buf, oasdiff; drivers .NET/Java/Node/Python/Go/Rust, AC-DRV-003; GUI, Playwright; dist; MSI + TC-INS-011 |

The test dates from 2026-11-30 (`834c85ef`, before M10a) and M10a did not change it; it is not classified: it was **not** compared with the pre-M10a base `3bb78122` (the gate logs older than M10a are no longer kept, and the block shows only under a whole gate's load). Unproven hypothesis: node 1's clock is an hour ahead; if the leadership reaches node 2 by an election rather than with the lease transfer, node 2 rightly waits out node 1's lease, which ends an hour later on its clock, and the test gives up at 60 s. Recorded in PROGRESS Known Issues.

## DEC-050: the gaps the owner asked to close (2026-12-17)

Commits `5658877d` … `bf362876` on `main` (local). Logs under `lane-logs/` and `gate-logs/`.

| DEC-050 item | Result | Evidence |
|---|---|---|
| (2) `fr_con_004_new_leader_with_a_lagging_clock_reads_the_acknowledged_write` against the base | **0 failures in 4 whole-suite runs**: base `3bb78122` 2/2 green (2111 tests), HEAD 2/2 green (2146). **The hypothesis of the first exit review is refuted**: in the Trio node 2 cannot get the leadership by an election (1 634 pre-votes without an answer: nodes 1 and 3, which do not tick, stay in their leader lease). **Cause found and reproduced**: when the transfer's messages are delayed while node 1 still ticks, node 1 gives the transfer up (it steps down), the lease handed to node 2 is never applied and nobody serves again — the test's tick order, not the product. Fixed in the seven Trio tests with that order (`Trio::move_leadership`: nobody ticks until the transferee leads; among them `fr_con_001_*` and `tc_rep_006_*`, a known intermittent) | `lane-logs/cmp-{base,head}-ws-{1,2}.log`; `dec050-scratch-election.log`, `dec050-scratch-abort.log`; test `dec_050_a_delayed_leader_transfer_still_moves_the_leadership` (mutant "old tick order": stuck 60 s with the gate's message); stress of the `embedded::cluster` tests 4/4 |
| (3) TTL on XDC targets | `ttl_sweep` skips a database flagged `target`; after failover it deletes what expired | `adr_049_ttl_sweep_skips_an_xdc_target` (mutant "no skip" killed: the sweep fails on the fence) |
| (3) configuration keys | `xdc.max_retention_secs` (86400, 60–2592000; named with its unit like the other integer keys) on the source, `xdc.poll_interval_ms` (1000, 10–60000) on the target | `adr_049_xdc_section_defaults_overrides_and_ranges`, `adr_049_source_hold_lasts_the_configured_retention` (mutant "retention ignored" killed: 86 400 000 ms); `tc_mdc_006_*` runs with both keys set |
| (3) host names in source addresses | `host:port`, every resolved address tried; malformed stops the stream, an unresolved name is retried (`Network::resolve`) | `tokio_network_resolves_host_names_and_ip_literals`; `tc_mdc_006_xdc_stream_*` addresses the source as `localhost:<port>` (mutant "IP only" killed) |
| (5) localities in `GET /api/v1/cluster/members` | optional `locality` per member, the allocator's view (`cluster.localities` entry, else the declared record); OpenAPI, REST golden and GUI types regenerated | asserted in `tc_mdc_001_cluster_localities_entry_overrides_the_nodes_record` (mutant "override ignored" killed) |
| (4) XDC job adoption after a kill | three kills of the node running the job (the first inside the bootstrap, checked by the absent frontier), adoption after the lease each time, the killed node restarted; at the end every acknowledged pair and a sample of the bootstrap on the target. Passed alone (426 s, runners 3 → 1 → 2 → 1, 5 558 pairs) and in gates 1–4 and 6. **It found a defect, PD-774** (below). No process-level mutant: the engine-level ones of PD-774 stand in for it | `tc_mdc_006_xdc_job_is_adopted_after_its_node_is_killed_during_steps` (runs alone in nextest) |
| (1) Session/Snapshot and the aliases in AC-DRV-003 | TC-DRV-CONF-CRUD-037 (every level and alias on `findById`) and CRUD-038 (Session and Snapshot within a session); the six runners take `readConsistency`/`maxStalenessMs` per operation | static check `driver_conformance` green; the six runners pass both cases against live servers (see "Gate" below) |
| (6) simulator | `--seeds 200 --workload all`: **200/200 in each of the seven workloads**, exit 0. Besides (not asked): `split-merge`, `rebalance`, `rebalance-faults` 200/200 × 3 isolation levels; **`split-merge-faults` 199/200: seed `0x27` does not converge, the same on the base `3bb78122` (PD-776, open)** | `lane-logs/dec050-sim-200.log`, `pd775-sim-*.log`, `pd775-seed27-base.log` |
| (6) Docker emulator steps | run once, **green**: TC-BKP-006 MinIO 4/4, TC-BKP-007/008 Azurite + fake-gcs 2/2, TC-EAR-005 OpenBao 5/5 and local-kms 1/1 (the block of `scripts/ci-local.sh` after `--no-docker`, in the clean worktree on `bf362876`) | `gate-logs/dec050-emulators-1.log` (exit 0) |

### Defects found while closing the gaps

1. **PD-774, XDC (M10a code), fixed `bf4856ad`.** The stream job was fenced by its job lease only (30 s, renewed between steps). In a loaded gate a bootstrap page outlasted it, three nodes ran the job at once, each fresh bootstrap released the others' holds on the source and the stream stopped in `failed` (`RGN-2007`). By reading the code, a stale runner's step could also commit over a newer one (frontier back, no consistent cut until the next step). Now a step's transaction, and the transition to `failed`, compare the stored record's position with the one the step started from; a fresh bootstrap keeps the other holds. Tests `pd_774_*` (three mutants killed). Left: overlapping runners duplicate work until the next heartbeat; a bootstrap page that cannot commit within the transaction limit under sustained overload is retried whole.
2. **PD-775, range lifecycle (code unchanged since the base `3bb78122`), fixed `bf362876`. An acknowledged write was lost.** Behind `tc_shd_005` in gate 5: `shop/2` was in none of the five stores (`gate-logs/evidence/tc_shd_005-gate5`), and a linearizable read answered "not found". After a snapshot of a range installed, `after_install` opened from an old split-off record a range that already had a replica on the node (created for its leader's message, awaiting its snapshot on another worker): a second copy at an old descriptor, which took the range's messages, applied a split the other replicas rejected, led, and sent its state to the replicas added later. Reproduced deterministically (`pd_775_*` in `rustegon-cluster` `rebalance`: two copies before the fix; two mutants killed). Residual in PD-775.
3. **PD-776, open (pre-M10a):** simulator `split-merge-faults` seed `0x27` (a replica never opens its range); not part of `--workload all` nor of the gate.
4. **Test defect fixed (`034126bd`):** `m6_w5_unique_index_holds_across_a_node_kill_and_restart` unwrapped a retryable refusal in its final count.

### Gate

| Run | Commit | Result |
|---|---|---|
| `gate-dec050-1.log` | `a5668e27` | nextest **2151/2151**; stopped at rustdoc (a broken intra-doc link, fixed `952c9e4a`) |
| `gate-dec050-2.log` | `952c9e4a` | 1 failed: `fr_rep_004_range_1_failover_keeps_a_live_nodes_epoch_lease_serving` (range 2 paused 1.009 s, limit 1 s: known intermittent) |
| `gate-dec050-3.log` | `952c9e4a` | 1 failed: `m6_w5_unique_index_*` (the test defect above) |
| `gate-dec050-4.log` | `034126bd` | 1 failed: `tc_shd_005` — every document unavailable 8–10 s (limit 5 s); `sync_data` of 360 ms on the five nodes at once |
| `gate-dec050-5.log` | `034126bd` | 2 failed: `tc_shd_005` (**PD-775**, the lost document) and the XDC adoption test (**PD-774**) |
| `gate-dec050-6.log` | `bf362876` | 1 failed: `tc_shd_005` — every document unavailable about 6 s; the slow reads wait in admission on the gateway node (1.87 s of 1.92 s), no second copy (the PD-775 path ran: "keys split off not cleared") |
| `gate-dec050-7.log` | `bf362876` | **nextest 2154/2154 (35 slow)**, doctest, rustdoc, deny, audit, buf, oasdiff, drivers .NET and Java 21 + 25 green; stopped at the Node.js driver: TC-DRV-CONF-CRUD-037 in the **runner** (it dropped `maxStalenessMs`: YAML integers are `bigint` there), fixed `27f828aa` |
| `gate-dec050-8.log` | `27f828aa` | **interrupted, no verdict**: started 19:37, cut by the suspension at 20:11 while building the dist archive (no `exit=` line, no process left). Passed before the cut: nextest 2154/2154 (34 slow), the six drivers, AC-DRV-003, GUI lint/unit/build, Playwright |
| `gate-dec050-9.log` | `3d437af1` (the code of `27f828aa` plus documents) | **GREEN, exit 0**, first run, recreated worktree, quiet host, 2026-12-18 08:30–09:18: fmt, clippy, nextest **2154/2154 (36 slow, 3 skipped)**, doctest, rustdoc, deny, audit, buf lint + breaking, oasdiff; drivers .NET (921), Java 21 + 25, Node.js, Python (181), Go (`-race` skipped, PD-192), Rust (45/45 + doctest + deny); AC-DRV-003 **128 passed in each of the 7 result files**, R1 coverage 130/130; GUI lint, unit 182/182, build; Playwright 27 passed, 1 skipped; dist archive, TC-INS-009; MSI + TC-INS-011. `tc_shd_005` passed (166 s), `fr_rep_004_range_1_failover_*` passed |

**Gate 9 ran to its end on the final commit, green.** Not in it (`--no-docker`): the Linux x64/arm64 containers, the Docker image and the DEB/RPM package tests; the emulator steps ran once on `bf362876` (item (6) above). The six drivers pass TC-DRV-CONF-CRUD-037 and 038 against live servers: .NET and Java in gate 7; Node.js (after the runner fix), Python (181 tests), Go and Rust (45 tests, in the clean gate worktree) run one by one against gate 7's release binaries (`lane-logs/dec050-{node,python,go,rust}-conf.log`, results `dec050-*-results.json`).

`tc_shd_005`'s pause (runs 4 and 6) compared with the base as the owner's rule asks: on `3bb78122`, in whole-suite runs of the same afternoon, it failed the same way (**every document unavailable 12.8 s**, `lane-logs/cmp-base-ws-3.log`), with other load-sensitive tests failing there too (`fr_con_004_request_deadline_*`, `tc_shd_004_*`, `tc_sch_001_*`; run 5 green; the two runs of the morning green). Classified: pre-existing, load-sensitive, not an M10a regression. The host ran short of memory once during these runs (a background build was stopped by the session for it). In the three failing clusters range 1's lease is balanced to node 5 two to four seconds after it joins, while it installs the snapshots of ten ranges: a candidate for the pause, not proven.

## Owner decision

**2026-12-18, DEC-051: M10a is closed.** PD-776 is deferred to before the 1.0 closing gate. `tc_shd_005`'s pause was not decided: it stays a classified, load-sensitive intermittent. M14 waits for the owner's confirmation. The history of the reviews follows.

First review (2026-12-17): defaults accepted, DEC-050. Second review, after DEC-050 (2026-12-18): the six items of DEC-050 are done and the gate is green on the final commit (`gate-dec050-9.log`, `3d437af1`). **M10a is proposed as done, for the owner to confirm.** Two points wait for the owner's word; neither is changed by this session:

1. **PD-776** (simulator `split-merge-faults`, seed `0x27` does not converge; the same on the base `3bb78122`; not in `--workload all` nor in the gate): fix it now, or before the closing gate of 1.0.
2. **`tc_shd_005`'s pause under load** (failed gates 4 and 6, and the base the same afternoon; passed gates 7, 8 and 9): accept it as a known intermittent, or bound the pause (e.g. no lease of range 1 to a node that still awaits snapshots — a candidate cause, not proven).
