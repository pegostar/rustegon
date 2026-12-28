# M12 core exit evidence — GUI (R1)

> 2026-11-13, coordinator. Exit items from [development-phases.md](../implementation/development-phases.md) (M12 **Exit**: AC-GUI-001/002; TC-GUI-001…040), restricted to the **R1 core screens** of PD-126 (shell, S01, minimal S03, S05–S11, S14–S17, S22–S23); the screens deferred with their server features (S02, S04, S12, S13, S18–S21, S24–S27, live views) and their TC-GUI items move to M12 full. How AC-GUI-001/002 are measured: PD-146.
> Statuses come from runs on `main`: `scripts/ci-local.sh --no-docker` on `6e45546` (lane SF merge) and, after `3c28974` (GUI tests only, no application code change), `npm run lint`, `npm test` and the full Playwright suite against the release binaries of that gate (`RGN_E2E_SERVE=rustegond`). Linux amd64/arm64 come from the full `ci-local.sh` of lane SF on the same server code. Windows 11 host.

## Status

**Complete (2026-11-13).** Every automated and manual item passed; the owner accepted the three R1 admin exclusions (PD-146) and approved the tag `m12-core-complete`.

## Gate runs

| Step | Result |
|---|---|
| `ci-local.sh --no-docker` on `6e45546`: fmt, clippy, nextest, doctest, rustdoc, deny, audit, buf, oasdiff | exit 0; nextest `1302 passed, 1 skipped` |
| Drivers (same run) | .NET 871 passed; Java BUILD SUCCESSFUL (JDK 21 + 25); AC-DRV-003 107/107 identical |
| GUI lint (`3c28974`) | ESLint, stylelint, Prettier clean; `check-i18n: 564 messages, Italian complete` |
| GUI unit (`npm test`, `3c28974`) | `check-api` OK; `check-coverage-map: 67 operations, 51 reachable from the GUI, 16 excluded with a reason`; 11 files, **127 passed** |
| GUI build budgets (`6e45546`) | initial JS 110.9 KB gzip (budget 350 KB); Monaco JS 1237.8 KB gzip (budget 1400 KB, lazy, PD-134) |
| Playwright e2e vs `rustegond` serving `/ui` (`3c28974`) | **18 passed** |
| Lane SF full `ci-local.sh` (Docker) | MinIO 4 passed; linux/amd64 and linux/arm64 each 1304 passed, 0 failed, 2 ignored |

## AC-GUI-001 — route → endpoint coverage

`gui/e2e/coverage-map.json` maps 17 GUI route keys (including the shell) to 51 of the 67 operations in `api/openapi/rustegon-v1.yaml`; `gui/scripts/check-coverage-map.mjs` (in `npm test`) fails on any operation that is neither routed nor excluded with a reason, on stale entries, and on reasonless exclusions (checked by removing one exclusion: the script fails naming it). The 16 exclusions (PD-146):

| Operations | Reason |
|---|---|
| `GET /api/v1/health/live`, `GET /api/v1/ping`, `GET /metrics` | probes and monitoring, not admin operations |
| `POST /api/v1/auth/scram/start`, `…/finish` | driver/CLI handshake; the GUI signs in with `POST /auth/login` |
| 5 × `/api/v1/transactions…` | data plane; GUI transaction mode moves with S12 (PD-137 (g)) |
| `PATCH …/documents/{id}`, `POST …/bulk`, `POST …/get-many` | data plane; the editor replaces with PUT + If-Match (PD-133) |
| `GET /databases/{db}`, `GET`/`PATCH /collections/{coll}` | **admin operations without a screen in R1** (no editable settings, PD-133) — accepted for R1 only at the owner's review |

E2e journeys over those routes: all pass (table below).

## AC-GUI-002 — accessibility

| Item | Evidence | Status |
|---|---|---|
| axe zero critical/serious, every route, light and dark | `tc_gui_a11y_every_route_light`, `tc_gui_a11y_every_route_dark` (login + 17 routes each, WCAG 2.0/2.1/2.2 A/AA tags) | passed |
| Keyboard journeys | `tc_gui_a11y_skip_link_and_landmarks`; `tc_gui_a11y_keyboard_only_query_journey` (sign in, side nav, database select, run a query with Ctrl+Enter, no mouse; 5/5 repeated runs) | passed |
| Lighthouse accessibility ≥ 95 | one-off run on `main` `c76f2e3` (owner-authorized, also run by the owner): `npx lighthouse@12.6.1 --only-categories=accessibility`, headless Chromium of Playwright, against the e2e `rustegond` serving `/ui`, signed in (session cookie; final URL = requested route, no redirect to login), `--force-prefers-color-scheme` light and dark: **100 on all 12 R1 routes in both schemes** (login, dashboard, data, query, indexes, security/users, security/roles, security/api-keys, backup, backup/restore, settings, change-password), no failed audit. Not automated (PD-146 (e)) | passed |
| NVDA manual checklist | [`nvda-checklist.md`](nvda-checklist.md), 22 steps over the R1 screens, run by the owner on 2026-11-13 against a fresh node seeded with `shop.orders`: **22/22 OK** | passed |

## TC-GUI items in R1 scope

| TC | Test(s) (`gui/e2e/`) | Status |
|---|---|---|
| TC-GUI-001 first-run wizard | deferred: S02 follows the M14a CLI wizard (PD-126) | M12 full |
| TC-GUI-002 login/lockout | `tc_gui_002_login_logout_and_return_url`, `…_wrong_password_and_unknown_user_get_the_same_message`, `…_lockout_after_repeated_failures`, `…_must_change_password_then_least_privilege`, `…_login_page_in_italian` | passed |
| TC-GUI-003 CRUD documents with revisions | `tc_gui_003_database_collection_document_crud`, `tc_gui_003_monaco_loads_under_the_csp_and_edits_json` | passed |
| TC-GUI-004 query + explain + suggested index | `tc_gui_004_run_a_query_and_see_results`, `tc_gui_004_explain_create_suggested_index_and_drop_it` | passed |
| TC-GUI-005 transactions mode | deferred with S12 (PD-137 (g)) | M12 full |
| TC-GUI-006 users & roles least privilege | `tc_gui_006_create_user_grant_role_and_delete`, `…_api_key_secret_shown_once_then_revoked`, `…_custom_role_and_effective_privileges` (least privilege: `tc_gui_002_must_change_password_then_least_privilege`) | passed |
| TC-GUI-007 backup & restore | `tc_gui_007_backup_verify_snapshot_and_restore_command` (restore is the generated offline CLI command, PD-126) | passed |
| TC-GUI-017 settings (PD-144) | `tc_gui_017_change_a_setting_and_restore_it` | passed |
| TC-GUI-008…010 and the rest up to 040 | cluster, change streams, import/export and other deferred screens (PD-126) | M12 full |

## Owner decision

2026-11-13: R1 admin exclusions accepted (PD-146), tag `m12-core-complete` approved. Remaining screens and TC-GUI items: M12 full.
