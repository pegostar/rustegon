# Implementation Rules (binding for every implementation session)

> Status: **Definitive**. These rules make the source of truth enforceable. They apply to humans and to Claude Code sessions alike.

## 1. Source-of-truth precedence
1. `docs/` and `decisions/` are normative. Code must conform to them.
2. If implementation reveals that a spec is wrong, incomplete or contradictory: **stop that item**, write the problem in `decisions/pending-decisions.md` (new PD) or propose an ADR change, update the spec, then implement. Never let code silently diverge.
3. Conflicts between documents: architecture-decisions.md (latest non-superseded ADR) > architecture/* > specifications/* > requirements/* wording. Record the conflict and fix the lower-precedence document in the same change.
4. Do not invent features not traceable to a requirement. Small internal helpers are fine; user-visible behaviour must map to an `FR-`/`NFR-` ID.

## 2. Definition of Done
A requirement (or task) is **Done** only when all hold:
- [ ] Code merged, follows coding-standards.md, CI green on all Tier-1 targets.
- [ ] Unit + integration tests listed for it in the spec exist and pass; property/simulation tests where the spec requires them.
- [ ] Acceptance criterion (AC-…) verified (automated where marked automated).
- [ ] Public API documented (rustdoc / XML docs / javadoc / OpenAPI descriptions).
- [ ] Metrics/logs added as specified.
- [ ] Traceability matrix row updated (`Impl` and `Tests` columns).
- [ ] PROGRESS.md updated (completed item, tests run, results).
- [ ] No `TODO` without issue reference; known limitations recorded in PROGRESS.md Known Issues.

Documenting a feature is **not** completion; an item with docs but no passing tests stays "In Progress".

## 3. Session protocol (Claude Code)
**At start**: read `CLAUDE.md` → `PROGRESS.md` → the docs referenced by the next action → inspect the actual repository state (files exist? tests pass? `cargo nextest run` on affected crates) → reconcile PROGRESS.md with reality if they differ (reality wins; note the discrepancy) → resume from the first incomplete item.
**During**: one requirement/task at a time; small commits; update PROGRESS.md after each significant task.
**Before ending**: everything saved/committed; PROGRESS.md updated with: what was completed, exact next action (file/function level), tests executed and results, open problems. Never end with a broken build on the main branch; if unavoidable, record it at the top of PROGRESS.md under "Known Issues" with exact error.

## 4. Testing rules
- Bugs get a regression test first (failing), then the fix.
- Concurrency/distributed code must have simulation tests (`rustegon-sim`) besides unit tests.
- Flaky tests are bugs: quarantine (with issue) within 24 h, never `#[ignore]` silently.
- Benchmarks: results only from `rustegon-bench` runs stored in `bench/results/` with environment manifest; never paste numbers into docs as achieved without a results file reference.

## 5. Configuration
Every new setting: added to the crate's typed settings struct with default, range, dynamic/static flag and doc string; appears in generated `docs` reference (`docs/reference/settings.md`, printed by `rustegon config reference`; a test of `rustegond` fails when it is stale and rewrites it with `RGN_FIXTURES_BLESS=1`); default chosen to be safe (secure-by-default, durability-by-default).

## 6. Formats and compatibility
- Any persisted format change bumps its version constant, includes reader support for previous versions, and adds a compatibility test with a fixture file committed under `tests/fixtures/formats/<format>/<version>/`.
- Protos: `buf breaking` must pass; error codes are append-only (`proto/errors.yaml`).

## 7. Dependencies
New dependency requires: purpose, alternatives considered, license check (cargo-deny allowlist), maintenance status (recent releases, maintainers), added to repository-structure.md table if it is a core dependency.

## 8. Security rules
No secrets in code, tests fixtures (use generated), logs; crypto only via approved crates (repository-structure.md); any change in authn/authz requires privilege-matrix test update; any new endpoint must declare its privilege in the service definition (enforced by build-time check).

## 9. Performance rules
Performance-sensitive PRs include before/after benchmark output; regressions > 5 % on tracked microbenchmarks fail CI (benchmark job on dedicated runner, nightly).
