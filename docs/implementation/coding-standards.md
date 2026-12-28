# Coding Standards

> Status: **Definitive**. Applies to all code in the repository. Language of code, identifiers, comments, commit messages: **English**.

## 1. General principles
Clean Code, SOLID where it reduces coupling (not as ceremony), separation of concerns by layer (crate graph), DRY without speculative abstraction ("rule of three" before extracting), small cohesive modules (target < 600 lines per file, < 60 lines per function excluding tests; exceptions justified in a comment), descriptive names, explicit error handling, structured logging, centralized configuration, testability through injected I/O traits. **Performance is the primary goal** but never at the cost of correctness; optimizations that hurt clarity require a benchmark proving the gain (linked in the PR).

Forbidden: overengineering, premature abstraction, unnecessary dependencies, duplicated code, magic numbers (use named `const` with a comment on units and origin), ambiguous APIs (booleans in public signatures → use enums), provisional implementations presented as final (any temporary code must carry `// TODO(RGN-<issue>): …` and be listed in PROGRESS.md Known Issues).

## 2. Comments
- Comment **why**, not what. Mandatory explanatory comments for: complex algorithms (cite paper/section), transactional logic (state invariants), concurrency (what is protected by what, lock ordering, memory orderings), memory management (ownership/lifetimes of buffers, arenas), distributed operations (failure cases handled), non-obvious decisions (link ADR).
- Every `pub` item has rustdoc (`#![warn(missing_docs)]`) with at least one sentence; fallible functions document `# Errors`; functions that may panic document `# Panics` (should be rare).
- Invariants as `debug_assert!` plus a comment; critical invariants as `assert!` (cheap) — e.g. MVCC timestamp monotonicity on apply.

## 3. Rust
### 3.1 Tooling (CI gates)
`cargo fmt --check` (rustfmt.toml: `max_width = 100`, `imports_granularity = "Crate"`, `group_imports = "StdExternalCrate"`); `cargo clippy --workspace --all-targets --all-features -- -D warnings` with workspace lints:
```toml
[workspace.lints.rust]
unsafe_op_in_unsafe_fn = "deny"
missing_docs = "warn"
rust_2018_idioms = "deny"
[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"          # allowed in tests via #[cfg_attr(test, allow(...))]
expect_used = "warn"          # allowed with a message explaining why it cannot fail
panic = "deny"
todo = "deny"
dbg_macro = "deny"
print_stdout = "deny"
large_futures = "warn"
await_holding_lock = "deny"
```
`cargo deny check`, `cargo audit`, `cargo machete` (unused deps), `cargo doc -D warnings`, `cargo nextest` for tests, `cargo llvm-cov` for coverage, `cargo +nightly miri test` on crates with unsafe (subset), `cargo fuzz` targets build check.

### 3.2 Errors
- Library crates: `thiserror` enums per crate; conversion into `rustegon_common::Error { code: ErrorCode, message, details, retryable, source }` at layer boundaries. No `anyhow` in libraries (allowed in bins/tests).
- Never swallow errors; never `unwrap()` on I/O or user input. Corruption and invariants violations are distinct error kinds (alerting).

### 3.3 Async and concurrency
- No blocking calls in async contexts (disk I/O through the I/O pool, CPU-heavy work through rayon pool via `spawn_blocking`-like bridge with bounded queues).
- No lock held across `.await` (`clippy::await_holding_lock`); prefer `parking_lot` for sync locks, `tokio::sync` only when awaiting is required.
- Document lock ordering in module docs where more than one lock exists; use `Arc<…>` sparingly in hot paths (prefer borrowing, arenas).
- Atomics: use the weakest correct ordering and comment the reasoning; default to `SeqCst` if unsure (with TODO to review).
- All time, randomness, network and file I/O through `rustegon-sim-api` traits so that `rustegon-sim` can run code deterministically (ADR-029). Direct use of `std::time::SystemTime::now`, `rand::thread_rng`, `tokio::net` outside the prod impl crate is a lint failure (custom `clippy.toml` `disallowed-methods`).

### 3.4 Unsafe code
Allowed only in: `rustegon-storage::{memtable, block, cache, io}`, `rustegon-index::vector::simd`, `rustegon-doc::rdoc::reader` (zero-copy), `bins/rustegond` (platform service/`prctl` calls), `rustegon-security::kms::dpapi` (the `ffi` module: `CryptProtectData`/`CryptUnprotectData`/`LocalFree`, Windows only; PD-014, DEC-045 (3)). Each `unsafe` block has `// SAFETY:` explaining why invariants hold; covered by Miri where possible and by fuzzing.

### 3.5 Performance practices
Avoid allocations in hot paths (reuse buffers, `SmallVec`, `bytes::Bytes` slicing); batch I/O and Raft proposals; benchmark-driven changes (`criterion` micro + macro workloads); `#[inline]` only with evidence; prefer data-oriented layouts in index structures.

### 3.6 Logging and metrics
`tracing` macros with structured fields (`info!(range_id = %id, applied = idx, "range applied snapshot")`); levels: `error` (needs operator action), `warn` (degraded), `info` (lifecycle, rare), `debug`/`trace` (development). Never log document contents, credentials or keys (use `Redacted<T>` wrapper whose `Debug`/`Display` prints `‹redacted›`). Metric names follow system-overview §7, registered in one module per crate.

### 3.7 Configuration
All tunables declared in one typed struct per crate implementing `Settings` (name, type, default, range, dynamic/static, docs) registered in `rustegon-common::settings`; no ad-hoc env var reads.

### 3.8 Testing conventions
Unit tests next to code (`#[cfg(test)] mod tests`), integration tests in `tests/`, property tests with `proptest` (persisted regressions committed), snapshot tests with `insta`; test names `fn <unit>_<condition>_<expected>()`; deterministic seeds printed on failure.

## 4. C# (.NET driver)
`dotnet format` + analyzers (`Microsoft.CodeAnalysis.NetAnalyzers` level `latest-all`, `TreatWarningsAsErrors=true`), nullable enabled, `ConfigureAwait(false)` in library code, `ValueTask` for hot paths, no `async void`, XML docs for all public APIs, `PublicAPI.Shipped.txt` (PublicApiAnalyzers) to guard breaking changes.

## 5. Java (driver)
Google Java Format (or Palantir) via Spotless, Error Prone + NullAway, Checkstyle minimal ruleset, `-Werror` for javac lint, japicmp for binary compatibility checks, JSpecify nullness annotations.

## 6. TypeScript / Angular
ESLint with `angular-eslint` recommended + `@typescript-eslint/strict-type-checked`, Prettier, `tsconfig` `strict: true`, `noUncheckedIndexedAccess: true`; Angular: standalone components only, `ChangeDetectionStrategy.OnPush` (zoneless), Signals for state, `inject()` over constructor injection, no `any` (lint error), components ≤ 400 lines, templates use control flow blocks (`@if`, `@for` with `track`), template-type-checking strict.

## 7. Git and reviews
Conventional Commits (`feat(storage): …`), small PRs (< 800 changed lines excluding generated), every PR links requirement IDs (`Implements FR-IDX-002`), updates traceability status and PROGRESS.md when it completes an item, CI green required, at least one review for core crates (`storage`, `mvcc`, `txn`, `raft`, `cluster`) focusing on invariants and failure handling.

## 8. File headers
```rust
// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors
```
