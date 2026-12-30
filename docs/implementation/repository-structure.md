# Repository Structure

> Status: **Definitive** (top-level layout and crate boundaries); new crates may be added via ADR.

```text
rustegon/
├── Cargo.toml                    # [workspace], shared [workspace.dependencies], lints
├── rust-toolchain.toml           # pinned stable toolchain + components rustfmt, clippy
├── deny.toml                     # cargo-deny: licenses allowlist, advisories, bans (no openssl)
├── .cargo/config.toml            # target-specific flags (e.g. target-cpu baseline x86-64-v2)
├── LICENSE, NOTICE, README.md, CLAUDE.md, PROGRESS.md, CONTRIBUTING.md, SECURITY.md
├── crates/
│   ├── rustegon-common/          # errors (ErrorCode enum generated from proto/errors.yaml), ids, config types, mem accountant
│   ├── rustegon-sim-api/         # I/O abstraction traits: Clock, Rng, FileSystem, Network, Spawner (prod + sim impls)
│   ├── rustegon-storage/         # LSM engine (memtable, sst, compaction, cache, codecs, crypto, ingest, checkpoint)
│   ├── rustegon-mvcc/            # MVCC encoding, reader/writer, intents, GC, HLC
│   ├── rustegon-raft/            # multi-raft driver over raft-rs, log store, snapshots, quiescence
│   ├── rustegon-cluster/         # gossip, liveness, meta ranges, range cache, router, allocator, splits/merges
│   ├── rustegon-txn/             # coordinator, parallel commit, wait queues, deadlock detection, consistency levels
│   ├── rustegon-doc/             # Value, RDoc codec, JSON/extended JSON, key encoding, update operators
│   ├── rustegon-catalog/         # descriptors, schema leases, validators, zone configs
│   ├── rustegon-index/           # secondary, unique, ttl, fts, geo, vector, mapreduce, advisor, builder
│   ├── rustegon-query/           # lexer, parser, ast, binder, planner, optimizer, executor, reference interpreter
│   ├── rustegon-engine/          # node-local engine facade (`EmbeddedDb`): documents, DDL, RGQL, cursors, index builds, statistics (PD-044)
│   ├── rustegon-timeseries/      # bucket model, codecs (delta-of-delta, gorilla, …)
│   ├── rustegon-cdc/             # rangefeed, resolved ts, change streams, subscriptions
│   ├── rustegon-xdc/             # cross-cluster replication, conflict resolvers
│   ├── rustegon-jobs/            # durable jobs framework + job implementations registry
│   ├── rustegon-security/        # authn (SCRAM, X.509, API keys, OIDC), RBAC, sessions, audit, KMS providers
│   ├── rustegon-net/             # TLS config & reload, listeners, peer transport
│   ├── rustegon-proto/           # public gRPC contracts compiled to Rust (prost messages, tonic clients/servers, descriptor set, error → status) (PD-045)
│   ├── rustegon-server/          # gRPC services (tonic), REST (axum + utoipa), WebSocket, GUI embedding
│   ├── rustegon-backup/          # backup/restore/PITR, destinations (local, S3 SigV4 client)
│   ├── rustegon-sim/             # deterministic simulation harness and workloads
│   └── rustegon-bench/           # benchmark workloads & runner (criterion for micro, custom for macro)
├── bins/
│   ├── rustegond/                # server binary (+ Windows service integration via windows-service crate)
│   └── rustegon-cli/             # `rustegon` CLI: init, shell, admin, import/export, backup, cert, debug
├── xtask/                        # `cargo xtask dist` (alias in .cargo/config.toml): release archives + SHA256SUMS, never shipped (PD-154)
├── proto/
│   ├── rustegon/v1/*.proto       # public API contracts (normative)
│   ├── rustegon/internal/*.proto # peer protocol (not public)
│   ├── errors.yaml               # error code catalog → generates Rust/C#/Java enums & docs table
│   └── buf.yaml, buf.gen.yaml
├── api/
│   ├── openapi/rustegon-v1.yaml  # generated, committed, diffed in CI
│   └── fixtures/                 # golden request/response pairs
├── drivers/
│   ├── dotnet/                   # Rustegon.Driver.sln (src/, tests/, samples/, generators/)
│   ├── java/                     # Gradle multi-project (driver, jackson, reactive, otel, bom, samples)
│   ├── conformance/              # shared YAML conformance tests + schema
│   └── DIVERGENCES.md
├── gui/                          # Angular 22 workspace (src/app/{core,shared,features,api}, e2e/, playwright.config.ts)
├── packaging/
│   ├── archive/                  # README.md quick start of the .zip/.tar.gz archives (PD-154)
│   ├── windows/                  # WiX v5 project, service config, upgrade codes
│   ├── linux/                    # nfpm.yaml, systemd units, default config, postinst/prerm scripts
│   └── docker/                   # Dockerfile, compose single-node & cluster, healthcheck
├── deploy/
│   ├── prometheus/rules.yml, grafana/dashboards/*.json
│   └── kubernetes/ (examples; operator out of scope 1.0)
├── tests/
│   ├── integration/              # multi-crate Rust integration tests (real processes)
│   ├── jepsen/                   # Elle/Porcupine-based checkers (Rust harness, histories as EDN/JSON)
│   └── chaos/                    # fault-injection scenarios against real clusters (toxiproxy, netem)
├── fuzz/                         # cargo-fuzz targets (own Cargo workspace, nightly only; README.md, regressions/)
├── bench/
│   ├── workloads/*.toml          # benchmark definitions
│   └── results/                  # measured results (JSON + environment manifest) — never hand-edited
├── docs/                         # this documentation (source of truth)
└── decisions/                    # decision registers
```

## Crate dependency rules (enforced by `cargo-deny` bans + a CI script checking `cargo metadata`)
```mermaid
graph TD
  common --> simapi[sim-api]
  storage --> common & simapi
  mvcc --> storage
  raft --> storage & common
  doc --> common
  catalog --> doc & mvcc
  cluster --> raft & mvcc & net & doc
  txn --> cluster & mvcc
  index --> txn & catalog & doc
  timeseries --> doc
  query --> index & txn & catalog & timeseries & simapi
  engine --> query & index & txn & catalog & cluster & storage & cdc
  cdc --> mvcc & doc
  index -.async consumers.-> cdc
  xdc --> engine & jobs & proto & net
  jobs --> catalog & doc
  security --> txn & catalog & storage & net
  backup --> engine & cluster & storage & jobs
  net --> common
  proto --> common
  server --> engine & query & security & cdc & xdc & backup & jobs & net & proto
  sim --> engine
```
(Arrows point from dependent to dependency.) No crate may depend on `rustegon-server`; no production crate may depend on `rustegon-sim` (test/simulation only).

The node-local engine API (`EmbeddedDb`: document writes, DDL, RGQL statements and explicit transactions, cursors, index builds, statistics) lives in `rustegon-engine` (PD-044), not in `rustegon-sim` where M2/M3 grew it: `rustegon-server` hosts it from M4 and cannot depend on the simulation crate. It takes every file system, clock and RNG as `rustegon-sim-api` trait objects (`EmbeddedDb::open`), so production passes the real implementations and `rustegon-sim` tests and workloads open it over `SimFileSystem`, `SimClock` and `SimRng`.

The generated public API (`proto/rustegon/v1`) lives in `rustegon-proto` (PD-045), not in `rustegon-server`: the generated clients are also needed by the `rustegon` CLI and integration tests, and nothing may depend on the server. The Rust driver (`drivers/rust/`, a cargo workspace of its own) does not use `rustegon-proto`: it compiles the same `.proto` files in its own `build.rs` so that it depends on no server crate (PD-180). Code is generated in `build.rs` by `protox` (pure-Rust protobuf compiler, so no system `protoc`) and `tonic-prost-build`, from the same `FileDescriptorSet` that the crate exports as `FILE_DESCRIPTOR_SET` (descriptor tests, gRPC reflection); generated code is not checked in. There is no `buf.gen.yaml` for Rust: `buf` is used for `lint`/`breaking` only, and the M11 drivers use their ecosystem's generator (`Grpc.Tools`, the protobuf Gradle plugin, …) from the same `.proto` files.

`rustegon-server` (PD-050) is split into `services` (transport-independent service structs and the per-request `RequestContext` parsed from `rgn-request-id`, `traceparent`, `grpc-timeout`/`X-RGN-Timeout-Ms`, `rgn-txn-id`, `rgn-causality-token`, `authorization`), `Executor` (runs the synchronous `rustegon-engine` API on Tokio's blocking pool with a bounded number of in-flight calls and deadline/cancel propagation) and `grpc` (tonic adapters, `ErrorDetail` mapping via `rustegon_proto::status`, response trailers, the TLS listener `GrpcServer`); the REST front end of wave 2b calls the same `services`. Wave 2b lane I (PD-052) adds `rest` (axum router over the same `services`: `Ctx` extractor building the `RequestContext` from HTTP headers and resolving the caller through `services::PrincipalResolver`, `ApiError` → protocol.md §7 status + JSON error body, session cookie + CSRF check, `utoipa` OpenAPI document checked in as `api/openapi/rustegon-v1.yaml`, the `RestServer` listener on 7780) and a private `listener` module with the accept loop, TLS policy (`ListenerSecurity`) and `ConnectionInfo` shared by the gRPC and REST listeners. Wave 2b lane H (PD-051) adds `security` (the `PrincipalResolver` of both front ends, per-RPC access table `RPC_ACCESS`, audit/rate-limit/lockout wiring, system store over `EmbeddedDb::system_transaction`, runtime settings, bootstrap entry point), `services::{auth, admin}` and their gRPC adapters plus the `grpc` gate; it adds the internal dependencies `rustegon-engine`, `rustegon-security`, `rustegon-catalog`, `rustegon-doc` and the workspace crates `toml` (settings as TOML text) and `zeroize` to `rustegon-server`, and `tempfile` as a dev-dependency of `rustegon-engine`. Wave 2b lane G (PD-053) adds the data plane: `services::{transactions, cursors, query, document, schema, idempotency, token, privileges, data}` (transaction and cursor registries, sealed continuation tokens, `rgn-request-id` dedup, per-statement privileges) with the gRPC adapters `grpc::{query, document, transaction, schema}`, `grpc::convert` and `grpc::ast` (structured RGQL); it adds the internal dependencies `rustegon-query` and `rustegon-index` and the workspace crates `aes-gcm` (token sealing), `prost` and `prost-reflect` to `rustegon-server`. M13a lane BC (PD-077) adds `services::backup` (`BackupService` over `rustegon-backup` destinations; the engine side behind the `BackupBackend` trait that `rustegond` installs with `Services::with_backup_backend`), `grpc::backup` and `rest::backup`; it realises the `server --> backup` edge and adds `rustegon-backup` to the `rustegon` CLI (offline verify, dump directory writer). M13a lane BE realises the PD-062 edge `backup --> engine` (`rustegon-backup` gains `rustegon-engine`, `rustegon-mvcc` and `rustegon-storage`: `physical` drives `EmbeddedDb::consistent_checkpoint`, `offline` drives `EmbeddedDb::open_restored`); the `BackupBackend` implementation lives in `rustegon-server::services::backup_engine` because the trait is the server's and `rustegon-backup` may not depend on the server; `rustegond` depends on `rustegon-backup` (`[backup]` settings, backend construction) and the CLI on `rustegon-storage` (KEK providers of an encrypted restore). M12 lane SG (PD-130) adds `rest::gui` (the `/ui` routes over a `GuiAssets` source, merged by `RestServer::with_gui`) to `rustegon-server` and `gui` (the `rust-embed` source over `gui/dist/`) to `rustegond`.

Optimizer statistics and the cost model live in `rustegon-query` (module `stats`), not in a crate of their own: system-overview.md assigns "CBO, statistics" to `rustegon-query`, they have no consumer outside the query engine, and the module needs only `rustegon-doc` (key encoding) plus `twox-hash` (already a workspace dependency), so `rustegon-query` does not yet pull `rustegon-txn`. The transactional driver of the stats job sits with its caller (`rustegon-sim::EmbeddedDb::analyze` until the jobs framework hosts it). `rustegon-sim` may depend on everything (test-only). Cycles are forbidden; if two crates need each other, extract a trait into the lower crate.

## Key third-party dependencies (justified)
| Crate | Purpose | Justification |
|---|---|---|
| `tokio` | async runtime | standard, required by tonic/axum |
| `tonic`, `prost`, `prost-types`, `tonic-prost` | gRPC/protobuf | ADR-014. `tonic` without its TLS features: TLS goes through `rustls` in `rustegon-net` (ADR-024), and `tls-aws-lc` would add a C/cmake build |
| `protox`, `tonic-prost-build` (build only) | proto → Rust codegen | PD-045: pure-Rust `protoc` replacement, so builds need no system `protoc` binary on any platform |
| `prost-reflect` (no default features; `rustegon-server`) | structured RGQL over gRPC | PD-053: maps `query_ast.proto` messages through their descriptors onto the validated JSON form of the AST, instead of ~100 hand-written converters. Already in the tree through `protox` (same version); pure Rust, Apache-2.0; no new crates in the lock |
| `axum`, `tower`, `hyper` | REST/WS | ecosystem standard |
| `hyper` (`server`, `http2`), `hyper-util` (`server-graceful`, `service`, `tokio`), `http`, `http-body`, `tower-service` (`rustegon-server`); dev: `tower` (`util`), `tonic-prost` | client gRPC listener | PD-050: the listener serves tonic's generated `Routes` over our own HTTP/2 connection loop instead of `tonic::transport::Server`, so sockets come from the sim-api `Network`, TLS from `rustegon-net` (no tonic TLS features, no aws-lc), deadlines fail with RGN-5006 + `ErrorDetail` (tonic's server-side `grpc-timeout` layer would answer a bare `CANCELLED`), and `rgn-*` trailers are added to every response. All of them were already in the tree through tonic (same versions); no new license or C build |
| `utoipa` | OpenAPI generation | contract from code |
| `axum` `ws` → `tokio-tungstenite` 0.29 / `tungstenite` (`rustegon-server`; dev: `tokio-tungstenite` with `connect`, `futures-util` `sink` for the test client) | WebSocket `/api/v1/ws` (PD-355, protocol.md §4.1) | The upgrade, the handshake key and the RFC 6455 framing are not written by hand (a frame parser on an authenticated socket is security-sensitive code); `axum`'s `ws` feature is the maintained integration with the router and extractors the REST front end already uses. It turns on axum's `tokio` feature (`axum::serve`, unused: connections are still served by our hyper loop, now `serve_connection_with_upgrades`). Alternatives: `fastwebsockets` (smaller, but no axum extractor without its own upgrade glue), SSE (no dependency, but protocol.md §4.1 specifies a WebSocket and SSE is one-way). New crates in the lock: `tokio-tungstenite`, `tungstenite`, `sha1` (handshake key) and, as second versions next to the ones already present, `rand`/`rand_chacha`/`rand_core`/`getrandom` (tungstenite's client-side frame masks; the server sends unmasked frames), `digest`/`block-buffer`/`crypto-common`/`generic-array`/`cpufeatures` (`sha1`); `cargo deny check` clean without `deny.toml` changes |
| `axum` (`json`, `query`, `matched-path`, `original-uri`; no `tokio`/`http1` server features), `utoipa` 6 (`macros` only), `utoipa-axum`, `serde_json`, `yaml-rust2`, `blake3`, `subtle`; `hyper` + `http1`, `hyper-util` + `server-auto`/`http1` (`rustegon-server`); dev: `http-body-util`, `hyper` (`client`) | REST front end and OpenAPI (PD-052) | `axum` was already in the tree through tonic's router (same version) and is served by our shared hyper loop, not `axum::serve`. `utoipa-axum` registers each handler in the router and in the OpenAPI document from one `routes!(…)` call, so an endpoint cannot be served undocumented (AC-API-002). The checked-in YAML is emitted through `yaml-rust2` (already a workspace dependency) instead of utoipa's `yaml` feature, which would add `yaml_serde`. `blake3`/`subtle` (workspace) derive and compare the session-bound CSRF token. New crates in the lock: `utoipa`, `utoipa-gen`, `utoipa-axum`, `pastey` (macro helper of `utoipa-axum`), `serde_path_to_error`, `serde_urlencoded`, `form_urlencoded`, `ryu` (axum `json`/`query`); all pure Rust, MIT OR Apache-2.0 except `ryu` (Apache-2.0 OR BSL-1.0, used under Apache-2.0); `cargo deny check` clean without `deny.toml` changes, no aws-lc |
| `rustls`, `tokio-rustls`, `rcgen` | TLS, cert generation (`rustegon-net`) | ADR-024, no OpenSSL. All three are built with the `ring` crypto provider only (`default-features = false`): the default `aws-lc-rs` needs a cmake/NASM C build; consequence: no post-quantum hybrid KEX in v1 (PD-046) |
| `x509-parser` | reading certificate fields (`notAfter` for reload and `rustegon_cert_expiry_seconds`, EKU for the node role) | pure Rust, MIT/Apache-2.0; already pulled by `rcgen`'s `x509-parser` feature (CA reload from PEM), so no extra parser |
| `time` | `OffsetDateTime` validity bounds required by the `rcgen` API | already a dependency of `rcgen`/`x509-parser`; `std` feature only |
| `raft` (raft-rs 0.7.0, `protobuf-codec`, no default logger), `slog` | consensus core, only inside `rustegon-raft::group`; `slog` because raft-rs logs through it | ADR-008, PD-002 (spike 2026-11-29): Apache-2.0; alternative `openraft` (several tasks and timers per group, no quiescence, async storage); no crates.io release since 2023-03 (upstream still active); brings `protobuf` 2 and `fxhash`, advisories RUSTSEC-2024-0437 and RUSTSEC-2025-0057 ignored in `deny.toml` / `.cargo/audit.toml` with the reason given there |
| `crossbeam-skiplist` | memtable | proven lock-free skiplist |
| `lz4_flex`, `zstd` | compression | ADR/§6 storage. `lz4_flex` (MIT): pure Rust, safe encode/decode features only; alternative `lz4` (C binding) rejected to avoid a second C build. `zstd` (MIT, binds BSD-3 libzstd via `cc`, no C++ — NFR-PORT-003, PD-013); alternative `ruzstd` is pure Rust but decode-focused. |
| `aes-gcm`, `sha2`, `hmac`, `pbkdf2`, `argon2`, `blake3`, `zeroize` | crypto | RustCrypto, audited |
| `subtle`, `base64`, `stringprep`, `x509-cert` | authentication (`rustegon-security::authn`, PD-047) | `subtle` (BSD-3, dalek): constant-time comparison of proofs, hashes and nonces — `==` on slices short-circuits; `base64` (MIT/Apache-2.0): SCRAM attributes and session tokens; `stringprep` (MIT/Apache-2.0): SASLprep (RFC 4013) required by RFC 5802 before key derivation, no maintained alternative; `x509-cert` (RustCrypto, Apache-2.0/MIT, pure Rust, `der`-based): client-certificate subject/SAN/EKU parsing for the X.509 → user mapping — `x509-parser` (nom-based, used by lane B for TLS) would also do, `x509-cert` was chosen to stay in the RustCrypto family already used for hashing. No zxcvbn crate: the password strength estimator is a small in-crate implementation (security.md §2.2, PD-047). |
| `twox-hash` (XXH3-64), `crc32c` | checksums | speed; `twox-hash` (MIT) chosen over `xxhash-rust` because the latter is BSL-1.0, outside the NFR-CMPL-001 allowlist — same algorithm, same on-disk checksums |
| `s2`, `geo` | geospatial | ADR-020 |
| `rust-stemmers`, `unicode-segmentation` | FTS analysis | ADR-018 |
| `rayon` | CPU pool | query exec |
| `tracing`, `tracing-subscriber`, `opentelemetry*` | observability | standard |
| `metrics` + `metrics-exporter-prometheus` | metrics | standard |
| `serde`, `serde_json`, `toml` | config/JSON | standard |
| `regex` | validator `pattern` (data-model.md §5, FR-SCH-002); RGQL `MATCHES` and `regex_*` functions (`rustegon-query`, compiled with a 1 MiB size limit) | the spec mandates Rust `regex` syntax with linear-time matching (no backtracking); MIT/Apache-2.0, maintained by rust-lang. `fancy-regex` / PCRE bindings rejected: backtracking (ReDoS) |
| `hyper` (`client`, `http1`), `hyper-util` (`tokio`), `http`, `http-body-util`, `hmac`, `sha2`, `rustls-native-certs` (`rustegon-backup`; since PD-762 the HTTPS client and SigV4 live in `rustegon-net::http`, which takes these crates plus `bytes` and `zeroize`, shared by the S3 destination and the KMS providers) | S3-compatible backup destination (PD-065, PD-086) | PD-065 option (b): `object_store`'s `aws` feature pulls the banned `aws-lc-rs`/`aws-lc-sys`, so the S3 client is a small hand-written SigV4 implementation over hyper HTTP/1.1, connections from the sim-api `Network`, TLS from `rustls` with the `ring` provider. Every crate except `rustls-native-certs` was already in the tree; `rustls-native-certs` (Apache-2.0/ISC/MIT, pure Rust) reads the operating-system trust store — `webpki-roots` was rejected because its CDLA-Permissive-2.0 license is outside the NFR-CMPL-001 allowlist. Azure Blob / GCS (M13b) are not covered |
| `rust-embed` | GUI embedding | single binary |
| `windows-service` | Windows SCM | service |
| `tikv-jemallocator`, `mimalloc` | allocators | PD-010 |
| `bytes` | shared immutable value buffers (memtable, engine API) | ecosystem standard, zero-copy slicing |
| `getrandom` | OS CSPRNG for the production `Rng` | smaller than `rand`; `rand` not needed until a seeded PRNG is |
| `rust-embed` 8 (no default features; `rustegond`) | GUI embedding (ADR-027, PD-130) | Named by ADR-027. New crates in the lock: `rust-embed`, `rust-embed-impl`, `rust-embed-utils`, `mime_guess`, `unicase`, `walkdir`, `same-file`, `winapi-util` (`mime_guess` only inside the proc macro; the server uses its own content-type table; `sha2` 0.11 and `mime` were already in the tree); all pure Rust, MIT, MIT OR Apache-2.0 or Unlicense OR MIT (used under MIT); `cargo deny check` clean without `deny.toml` changes |
| `clap` | CLI argument parsing (`rustegond`, `rustegon`) | standard, derive API |
| `rpassword` | Password prompts without echo in the `rustegon` CLI (PD-058) | Apache-2.0, pure Rust over `libc`/`windows-sys` (already in the tree); a hand-written termios/console-mode switch would need `unsafe` |
| `thiserror` | per-crate error enums (coding-standards §3.2) | de-facto standard derive, no runtime cost; hand-written `Display`/`Error` impls rejected as boilerplate |
| `yaml-rust2` | build-time parsing of `proto/errors.yaml` | maintained pure-Rust YAML 1.2 (serde_yaml is deprecated) |
| dev: `proptest`, `insta`, `criterion`, `cargo-fuzz`/`libfuzzer-sys`, `tempfile` | testing | — |
