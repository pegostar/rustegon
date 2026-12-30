# M11 exit evidence — .NET and Java drivers (R1)

> Coordinator, 2026-11-12. Exit items from [development-phases.md](../implementation/development-phases.md) (M11 **Exit**): AC-DRV-001…003 ([acceptance-criteria.md](acceptance-criteria.md)). M11 exits "for all six drivers"; **R1 covers .NET and Java only** (DEC-014, DEC-019): Node.js, Rust, Python and Go are later releases and are not evidenced here.
> Every status in "Gate run" comes from one run of `bash scripts/ci-local.sh --no-docker` on `main` `012614a` plus the `retry.yaml` scenario committed right after as `297fd2d` (the tree of `297fd2d`), Windows 11 host `dev-win11-x64`. `f45eb82` only adds documentation. The Java Central validation and reproducibility checks were run by hand on `main` `f45eb82` right after the gate.

## Gate run

| Step | Result |
|---|---|
| fmt, clippy `-D warnings` | green |
| nextest `--workspace --all-features --profile ci` | `1285 tests run: 1285 passed (4 slow), 1 skipped` |
| doctest, rustdoc `-D warnings`, `cargo deny check`, `cargo audit`, buf lint, buf breaking vs `api-v1-alpha` | green |
| drivers: release `rustegond` + `rustegon-cli` of the same tree → `RUSTEGON_BIN_DIR` | built |
| .NET `dotnet build -c Release -warnaserror` | `Avvisi: 0, Errori: 0` (warnings 0, errors 0) |
| .NET `dotnet test` | `totale: 871, non riuscito: 0` (871 total, 0 failed) |
| Java `./gradlew clean check` (JDK 21 `test`, JDK 25 `testJdk25`, javadoc, `jpmsSmoke`, `jpmsSmokeJdk25`) | `BUILD SUCCESSFUL`; JDK 21 **239 tests, 0 failures, 0 skipped**; JDK 25 **239 tests, 0 failures, 0 skipped** |
| AC-DRV-003 comparison (`rustegon-common::driver_results`) | dotnet / java-jdk21 / java-jdk25: 107 passed, 0 failed, 0 skipped each; **dotnet vs jdk21: 107 of 107 identical, 0 differences; dotnet vs jdk25: 107 of 107 identical, 0 differences**; **r1 coverage: 109 of 109 operations** |

Not part of `ci-local.sh --no-docker` (Docker, cross-arch, sim): the drivers changed no Rust product code in M11 waves 2–3, so the linux/amd64, linux/arm64, MinIO and 200-seed sim gates of M13a (`docs/testing/m13a-exit.md`) still describe the server. Lane RS (test-only Rust change) ran the full `ci-local.sh` including linux/amd64 and linux/arm64, all green.

## Exit table

| Exit item | Criterion | Evidence | Status |
|---|---|---|---|
| **AC-DRV-001** | .NET driver passes the conformance suite on `net10.0`; docs/package validation clean | `tc_drv_net_020_conformance_suite` (107 tests against real `rustegond`), `tc_drv_net_016_retry_scenario` (every `retry.yaml` scenario on the fake server), `tc_drv_net_001_conformance_codec_vectors`, `tc_drv_net_008_conformance_connstring_cases`, `tc_drv_net_011_conformance_ast_vector`, `tc_drv_net_018_conformance_scram_vector`, `tc_drv_net_023_cross_driver_mapping_vectors`; XML docs: `GenerateDocumentationFile` + `-warnaserror` → no CS1591 (0 warnings above); package validation: `tc_drv_net_027_package_validation_and_contents` (`dotnet pack` with `EnablePackageValidation`, payload, nuspec, strong name, `.snupkg`); samples compile: `samples/Rustegon.Driver.Sample` is in the solution built above, and `tc_drv_net_026_native_aot_sample_runs_against_rustegond` publishes it with Native AOT and runs it against `rustegond` | **PASS** (all in the 871 above) |
| **AC-DRV-002** | Java driver passes the conformance suite on JDK 21/25; javadoc/Central validation clean | `ConformanceSuiteTest` incl. `tc_drv_java_020_every_r1_operation_is_covered_and_results_are_written`, `tc_drv_java_017_retry_scenarios_on_the_fake_server`, codec/connstring/AST/SCRAM conformance tests (`tc_drv_java_001…011`), `MappingVectorsTest` `tc_drv_java_023_cross_driver_mapping_vectors`, on both JDKs; javadoc with `-Xdoclint:all` and `-Werror` (`driver/build.gradle.kts`), javac `-Xdoclint:all/protected -Werror` for `driver` and `processor`, all part of `check`; samples compile: `samples` module (`Quickstart`, JPMS smoke on both JDKs) part of `check`; Central validation: `validateCentralBundle` (POM metadata, sources/javadoc jars, checksums, payload, runtime dependency set) — rerun on `main` `f45eb82` after the gate: `./gradlew publishToLocalRepo validateCentralBundle` → "validateCentralBundle: OK (3 modules)" (notes: SNAPSHOT version, not signed) | **PASS with gaps** (see Open points: no real Central upload, no GPG signature) |
| **AC-DRV-003** | Suite covers 100 % of the Driver Conceptual Model operations; both drivers give identical results | `crates/rustegon-common/tests/driver_results.rs` `ac_drv_003_driver_results_are_identical_and_cover_every_r1_operation` in the drivers step: 107/107 identical (.NET vs JDK 21, .NET vs JDK 25), **109/109 `r1` operations** of `drivers/conformance/model.yaml` covered by a test passed on every run; normalisation rules in `drivers/conformance/README.md` §6 (PD-114) | **PASS for `r1`**: the 13 operations marked `deferred` in `model.yaml` (later releases) are not covered by design |

## Per-range test map

| Range | .NET | Java |
|---|---|---|
| 001…010 foundation | `tc_drv_net_001…010_*` | `tc_drv_java_001…010_*` |
| 011…020 client API, retries, transactions, conformance runner | `tc_drv_net_011…020_*` | `tc_drv_java_011…020_*` |
| 021…025 object mapping | `tc_drv_net_021…025_*` (source generator, attributes, type mapping, polymorphism, reflection fallback) | `tc_drv_java_021…025_*` (annotation processor, records/POJOs, type mapping, sealed hierarchies, runtime mapper) |
| 026…030 packaging and robustness | 026 Native AOT sample, 027 package validation, 028 `tc_drv_net_028_thousand_concurrent_operations_complete_within_the_pool`, 029 kill/restart + lost commit reply (`tc_drv_net_029_*`); **030 compatibility matrix deferred** (PD-119) | 026 `jpmsSmoke`/`jpmsSmokeJdk25`, 027 `validateCentralBundle` (OK on `main`), 028 `drivers/java/scripts/verify-reproducible.sh` (on `main`: "TC-DRV-JAVA-028 OK: 6 jars byte-identical across two clean builds"), 029 `tc_drv_java_029_platform_threads_…` / `…_virtual_threads_…_without_pinning`, 030 `tc_drv_java_030_*` |

## Bugs found and fixed during M11 waves 2–3

- **Double apply after a commit lost in transport** (Java PD-122, .NET PD-119): a `Commit` failing without `ErrorDetail` after it was sent was retried as Unavailable, so `withTransaction` could re-run a callback whose commit had applied. Both drivers now report RGN-2006 and resolve through `Status`; shared scenario `with_transaction_commit_transport_failure_resolves_via_status` in `retry.yaml`.
- **Status poll failure re-ran the transaction** (Java, coordinator review of DJ2): a failing `Status` poll after RGN-2006 reached the retry path; fixed, shared scenario `with_transaction_status_poll_failure_keeps_polling`.
- **Java operation timeout restarted on every attempt** (lane DX): one deadline per operation now (`retry.yaml` R8).
- **Hand-written TLS REST test clients never flushed** (lane RS, PD-105): the "REST large-request stall" Known Issue; the server was correct.
- Runner normalisation differences (26 of 107 tests at the first comparison, none in the drivers), `.proto` copies in the Java driver jar, `Nullable<T>` null read as `default(T)` in the .NET reflection codec.

## Open points (owner decision for the M11 R1 tag)

- **Not verifiable on this host:** real upload to Maven Central and its validator, GPG signatures (no key: signing configured but never exercised), NuGet/Authenticode signing (no certificate; documented as a release step, PD-118), the SourceLink map (the clone has no `origin` remote; the test checks it only when one exists), Native AOT on Linux.
- **Deferred by decision:** TC-DRV-NET-030 compatibility matrix (one server version exists; PD-119), observability / DI / OpenTelemetry packages and the Java Jackson module (M11-R2), Java async API (PD-069), the .NET discriminator field override (PD-116), shaded `-all` Java jar (needs the Shadow plugin; PD-120).
- ~~**Server follow-up (Rust):** after a node restart, `Status` of a transaction the node no longer knows answers RGN-1030~~ — **resolved after the tag** (lane TX, `9c4f022`, PD-121 option (a'), PD-123…125): the server answers from the persisted transaction record (expired `PENDING` → aborted durably, ABORTED `coordinator_lost`; `Commit` → RGN-2002 retryable); no record still answers RGN-1030, never ABORTED (a one-phase commit deletes its record). Both drivers' reconnect tests now poll to ABORTED (`tc_drv_net_029`, `tc_drv_java_030`).
- PD-106 (HTTP/1.1 over-limit body may reset instead of 413) stays open.
- The drivers step of `ci-local.sh` runs `clean check` only: `validateCentralBundle` and `verify-reproducible.sh` were run by hand on `main` (above) and are not yet part of the script.
- `cargo xtask trace --write` does not exist; traceability rows are edited by hand.
