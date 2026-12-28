# M14a exit evidence — installation (R1)

> 2026-11-14, coordinator. Exit items from PD-147 (development-phases.md M14a has no exit of its own): TC-INS-007 on amd64 and arm64, TC-INS-008 single node, TC-INS-009 archive and Docker walk-throughs ≤ 10 min plus a manual owner walk-through, AC-INS-003 (single node), AC-INS-004, FR-INS-004 CLI wizard, unsigned archives windows-x86_64 / linux-x86_64 / linux-aarch64 + `SHA256SUMS`. MSI, DEB/RPM, signing, SBOM, published multi-arch tags and the 3-node compose stay in M14 / R3.
> Lanes DK (PD-148…150), IW (PD-151, PD-152; PD-153 unused) and AR (PD-154…156) were merged fast-forward after rebase in the order DK → IW → AR; the TC-INS-009 Docker variant was added by the coordinator (`7698285`, PD-156). Windows 11 host, Docker Desktop (buildx, QEMU for arm64).

## Status

**Complete (2026-11-14).** Every exit item passed, including the owner's manual walk-throughs; the owner approved the tag `m14a-complete`.

## Gate runs

| Run | Result |
|---|---|
| DK lane, full `ci-local.sh` on `adb74f7` (stopped by the owner's choice before arm64, see note) | fmt, clippy, rustdoc, deny, audit, buf, oasdiff OK; nextest `1309 passed, 1 skipped`; .NET + Java OK; AC-DRV-003 107/107; GUI 127 unit, e2e 18/18; MinIO 4; image linux/amd64 TC-INS-007 + TC-INS-008 passed; linux/amd64 container (same command as the script) clippy clean, 1311 passed, 0 failed, 2 ignored |
| Main after DK (`adb74f7`), `ci-local.sh --no-docker` | exit 0; nextest `1309 passed, 1 skipped`; drivers, AC-DRV-003, GUI e2e 18/18 |
| IW lane rebased (`487d362`), full `ci-local.sh` up to arm64 | nextest `1320 passed, 1 skipped`; drivers OK; AC-DRV-003 107/107; GUI 127 / 18; MinIO 4; image amd64 TC-INS-007/008 passed; linux/amd64 1322 passed, 0 failed, 2 ignored |
| Main after IW (`487d362`), `ci-local.sh --no-docker` | exit 0; nextest `1320 passed, 1 skipped`; AC-DRV-003 107/107; GUI 127 / 18 |
| **AR lane rebased (`98d9f5e`), full `ci-local.sh`, `RGN_DOCKER_PLATFORMS="linux/amd64 linux/arm64"`** | **"all gates green", exit 0**; nextest `1327 passed, 1 skipped`; drivers OK; AC-DRV-003 107/107; GUI 127 / 18; TC-INS-009 archive 6 s; MinIO 4; images **linux/amd64 and linux/arm64**: TC-INS-007 + TC-INS-008 passed; containers **linux/amd64 and linux/arm64** each 1329 passed, 0 failed, 2 ignored, clippy clean |
| Main after AR (`98d9f5e`), `ci-local.sh --no-docker` | exit 0; nextest `1327 passed, 1 skipped`; TC-INS-009 archive 6 s |
| Main final (`7698285`), `ci-local.sh --no-docker` | exit 0; nextest `1327 passed, 1 skipped`; Java OK; AC-DRV-003 107/107; GUI 127 unit, e2e 18/18; TC-INS-009 archive 7 s |

Note (owner decision, this session): arm64 ran once, on the last lane (AR), whose tree contains DK and IW; DK and IW were gated on amd64 only (their `ci-local.sh` was stopped when the arm64 step started and the linux/amd64 container step was run by hand for DK).

## Exit items

| Item | Evidence | Status |
|---|---|---|
| TC-INS-007 image smoke, amd64 + arm64 (uid 10001, read-only root FS, healthy, `/ui`, readiness, secrets 0600) | `scripts/docker-tests.sh` in the AR full gate, both platforms; image 116 MB (amd64) | passed |
| TC-INS-008 docker.md §4 compose, single node (block extracted verbatim, equal to `packaging/docker/compose.yaml`, REST login as admin, `/ui`) | same runs, both platforms | passed |
| TC-INS-009 from the release archive (unpack → `rustegon init --non-interactive` → `rustegond` → GUI login, ≤ 600 s) | `scripts/walkthrough.sh`: 6–7 s on the Windows host (AR gate, main gates) | passed |
| TC-INS-009 Docker variant (docker.md §4 with the shipped compose → healthy → GUI login, ≤ 600 s) | `scripts/walkthrough.sh --docker` (`7698285`): 12 s; run by `ci-local.sh` after the native image tests | passed |
| Manual owner walk-through, archive (Windows, README quick start, `Expand-Archive`) | owner, 2026-11-14, `rustegon-0.1.0-dev.423+g7698285-windows-x86_64.zip`: about 2 minutes to the signed-in console | passed |
| Manual owner walk-through, Docker (docker.md §4) | owner, 2026-11-14: about 2 minutes to the signed-in console | passed |
| AC-INS-003 single node (`rustegond --config-from-env`, auto-init, auto-TLS) | `fr_ins_003_*` (rustegond, CLI), `tc_ins_007_health_port_from_listen_address`; TC-INS-007/008 | passed |
| AC-INS-004 / FR-INS-004 CLI wizard (`rustegon init` on a terminal, TLS import, encryption at rest) | `bins/rustegon-cli/tests/init_wizard.rs` (lane IW, PD-151/152), in every nextest run above | passed |
| Unsigned archives + `SHA256SUMS` | `cargo xtask dist` on a clean tree at `7698285` (below) | passed |

## Archives (`cargo xtask dist`, clean tree, `7698285`)

| Archive | Bytes | SHA-256 |
|---|---|---|
| `rustegon-0.1.0-dev.423+g7698285-windows-x86_64.zip` | 17,291,560 | `9fc17609787c618db801693cafe103aa20a3a4f63d677e1df8b074e2c3b804b8` |
| `rustegon-0.1.0-dev.423+g7698285-linux-x86_64.tar.gz` | 18,784,915 | `9daf828493c3a740cc9d4455e92f2197347c0c39909c7354880534945da50c11` |
| `rustegon-0.1.0-dev.423+g7698285-linux-aarch64.tar.gz` | 18,608,999 | `36b98b9327486041e678d47e2a23e3910277c69b286f2c430b6b899b82a77999` |

`sha256sum -c SHA256SUMS`: OK for all three. Each archive holds one top-level directory with `rustegond`, `rustegon`, `README.md`, `LICENSE`, `NOTICE`, `THIRD-PARTY-LICENSES.txt`, `rustegon.toml` (tar: binaries 0755, rest 0644). In `debian:bookworm-slim` (amd64 native, arm64 under QEMU) both Linux binaries print `0.1.0-dev.423+g7698285` for `--version`. The archives are not kept in the repository (`dist/` is ignored).

## Not covered / limits

- The Linux archives were checked with `--version` only; the scripted walk-through runs on the Windows host.
- On a tree with uncommitted changes (e.g. `main` with the PD-035 row) `cargo xtask dist` stamps `.dirty`; exit archives come from a clean worktree.
- `scripts/walkthrough.sh` uses ephemeral ports and the e2e harness's disabled auth rate limits (PD-156); the Docker variant uses the fixed ports 7700/7780 of docker.md.
- `rustegon health` has no timeout of its own (Docker's healthcheck `--timeout` bounds it, PD-149).
- `cargo xtask trace` does not exist (PD-154); the owner removed it from CLAUDE.md §5 (2026-11-14).
