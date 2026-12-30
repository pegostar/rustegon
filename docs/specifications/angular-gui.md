# Angular GUI Specification (Rustegon Console)

> Status: **Definitive** (screens, behaviours), visual details **Provisional** (to be refined in M12 design review). Feature F30. Stack ADR-027 / ADR-033: Angular 22, standalone components, Signals, zoneless change detection, ng-bootstrap 21 + Bootstrap 5.3 + CDK ("liquid glass" design system, `gui/README.md`), Monaco, ECharts, Playwright, axe-core. Backend: REST + WebSocket of [protocol.md §4](protocol.md#4-rest-api-apiv1).

## 1. Application architecture
```
gui/
  src/app/
    core/            auth (session, CSRF), http interceptors (errors, timeout, trace id), ws.service,
                     connection.store, permissions.service (privilege-driven UI), notification.service, theme
    shared/          ui kit: rg-data-grid (virtual scroll, CDK), rg-json-editor (Monaco), rg-json-tree,
                     rg-empty-state, rg-error-panel, rg-skeleton, rg-confirm-dialog (typed confirmation), rg-field, rg-dialog,
                     rg-chart (ECharts wrapper), rg-duration, rg-bytes, rg-status-badge, rg-code-block
    features/        one folder per screen group (lazy routes), each with *.page.ts, components, *.store.ts
    api/             generated typed client from OpenAPI (openapi-typescript + thin fetch wrapper)
```
- **State**: feature stores built on `signal`/`computed`/`resource()` (`httpResource` for GET); no NgRx (overkill; Signals suffice). Mutations via service methods returning Promises/Observables; optimistic UI only for idempotent toggles.
- **Routing**: lazy `loadComponent`, route guards `authGuard`, `privilegeGuard(action, resourceFrom(route))`. Deep links for every entity (`/db/:db/c/:coll/doc/:id`).
- **Permissions-driven UI**: controls requiring missing privileges are hidden or disabled with tooltip "Requires privilege X" (server remains authority).
- **Theming** (ADR-033): "liquid glass" design system on Bootstrap 5.3 color modes (`data-bs-theme`), tokens in `gui/src/styles/_tokens.scss`; light/dark/system; density setting (comfortable/compact); aurora background, glass surfaces, copper gem brand mark; opaque surfaces under `prefers-reduced-transparency` or without `backdrop-filter`, static under `prefers-reduced-motion`, system colors under `forced-colors`.
- **i18n**: Angular built-in i18n; locales `en` (default), `it`, `de`, `es` and `fr` (*Provisional, PD-231*: de/es/fr added; the language menu offers all five, the browser language picks one at first visit); all strings externalized, including the label and description of each known setting (S17; a setting the console does not know shows its key and the server's English description).
- **Performance budgets**: initial JS ≤ 350 KB gzip; route chunks ≤ 200 KB; Monaco and ECharts lazy-loaded; grids virtualized (10⁵ rows rendering ≥ 55 fps). *Provisional (PD-134)*: the lazily loaded Monaco chunks and workers (core alone ≈ 700 KB gzip) have their own budget, Monaco JS ≤ 1400 KB gzip in total, checked by `gui/scripts/bundle-size.mjs`; Monaco is fetched only when an editor opens (`shared/monaco.ts` `loadMonaco()`, same-origin workers, `monaco.css` as a non-injected global style).
- **Security**: no tokens in localStorage; CSP compliant (no inline scripts/styles beyond Angular's nonce support); all user-supplied content rendered as text (JSON viewer escapes).

## 2. Global UX conventions (apply to every screen)
| Aspect | Rule |
|---|---|
| Loading | Skeletons for content areas after 200 ms (no flash for fast loads); progress bars for long operations with cancel when cancellable |
| Empty states | `rg-empty-state` with illustration-free icon, one-sentence explanation, primary action (e.g. "Create collection") and docs link |
| Errors | Inline `rg-error-panel` showing message, `RGN-` code, trace id (copyable), retry button for retryable errors; toasts only for background operations; 401 → redirect to login preserving URL; 403 → inline "insufficient privileges" |
| Destructive actions | Confirmation dialog; dropping database/collection/user and restores require typing the object name |
| Forms | Reactive typed forms (signal-based forms when stable in Angular 22, else `FormGroup` typed); inline validation on blur and submit; server validation errors mapped to fields by JSON pointer |
| Responsive | Breakpoints: ≥ 1280 full (side nav expanded), 960–1279 (nav collapsed to rail), 600–959 (nav as drawer, tables become cards for lists < 6 columns), < 600 read-mostly (query editor and document editor usable; complex admin screens show summary + "best on larger screen" notice) |
| Accessibility | WCAG 2.2 AA: keyboard reachable (visible focus, skip link, no traps), ARIA landmarks, roles for grid (`role=grid` with arrow navigation), charts have data-table alternatives, contrast ≥ 4.5:1, motion respects `prefers-reduced-motion`, live regions for async results, forms labelled, error text associated via `aria-describedby` |
| Visual language | ADR-033 as amended by ADR-050 ("light rim"): the accent marks the primary action and every active or selected control as a gradient border on a neutral glass fill, never as an opaque fill; destructive actions use a danger rim and danger text; page titles in the plain text color. A rim is never the only signal of a state |
| Time | All timestamps shown in user's timezone with UTC tooltip; relative times for recency |
| Refresh | Live screens update via WebSocket; others have manual refresh + auto-refresh selector (off/5 s/30 s) |

## 3. Navigation map
```mermaid
flowchart LR
  Login --> Dashboard
  Dashboard --> Data[Data: Databases → Collections → Documents]
  Dashboard --> Query[Query editor]
  Dashboard --> Indexes
  Dashboard --> Ops[Operations: Transactions, Change streams, Import/Export]
  Dashboard --> Sec[Security: Users, Roles, API keys, Audit]
  Dashboard --> Cluster[Cluster: Nodes, Ranges, Replication, Multi-DC]
  Dashboard --> Mon[Monitoring: Metrics, Logs, Diagnostics]
  Dashboard --> Bkp[Backup & Restore]
  Dashboard --> Cfg[Settings]
```

## 4. Screens
Each screen lists: **Purpose · Components · Functions & interactions · Validations · Errors · Loading/Empty · Responsive · A11y**. Global conventions (§2) apply in addition.

### S01 Login & connection
- **Purpose**: authenticate to the cluster served by the current origin, or to a saved connection (S04).
- **Components**: username/password form, "Sign in with SSO" (when OIDC configured), connection selector, server info footer (version, cluster name).
- **Functions**: SCRAM login via `/auth/scram/*`; must-change-password flow; lockout message with remaining time.
- **Validations**: required fields; password never stored.
- **Errors**: 4001 (generic "invalid credentials" — no user enumeration), 4007 locked, 4003 rate-limited (countdown), TLS/network errors with guidance.
- **Loading/Empty**: button spinner. **Responsive**: centered card all sizes. **A11y**: autofocus username, `autocomplete` attributes, errors announced.

### S02 First run (PD-785 (a), DEC-055; FR-INS-004)
- **Purpose**: the GUI first run of a node an installer set up (turnkey, ADR-036). There is no setup mode: the MSI/DEB/RPM initialize the node, and its first sign-in as `admin` / `admin` forces a password change (S01). Right after that change, when the node's setting `security.turnkey_admin` is true, the console shows the first-run page `/welcome` once, then goes where the user was heading (`returnUrl`). A user who cannot read the settings, a voluntary password change, or a node not set up by an installer goes straight on.
- **Content**: what the installer configured, read from `GET /api/v1/settings` (`listen.http`, `listen.grpc`, `security.tls`, `storage.encryption`; a note when both listeners are on the loopback address); next steps: serve other hosts (TLS first, then the listen addresses, a restart; link to Settings → Network), encryption at rest (link to Settings → Storage, read the security guide first), the driver connection string `rustegon://admin:<password>@localhost:<gRPC port>/<database>` (with `?tls=true&tlsCaFile=ca.crt` when TLS is on); a **Continue** button.
- **Errors**: settings not readable → error panel with retry; Continue still works.
- **A11y**: one `h1`, sections with headings, axe in both themes (route `welcome`).
- *Not built (was the S02 setup wizard)*: an uninitialized node serving a wizard (`initialized=false`, localhost or one-time token), cluster name and mode, TLS/encryption choices in the browser. The CLI wizard `rustegon init` (PD-151) covers configuration before the first start.

### S03 Dashboard
- **Purpose**: at-a-glance health.
- **Components**: status banner (healthy/degraded/critical with reasons), KPI tiles (QPS reads/writes, p99 latency, active txns, connections, storage used/free, replication: under-replicated/unavailable ranges), charts (throughput, latency percentiles, CPU/memory/disk per node — last 1 h, selectable 15 m/6 h/24 h), recent alerts, recent jobs, top slow queries, advisor recommendations count.
- **Interactions**: tile click → drill-down screen; time range picker. **Empty**: fresh cluster shows "Create your first database" call-to-action.
- **Responsive**: tiles reflow 4→2→1 columns; charts stack. **A11y**: each chart has "View as table".

### S04 Connections manager
- **Purpose**: manage multiple clusters when the GUI is run standalone (desktop/web hosted) — list, add, edit, test, remove connections (stored in browser per user: endpoint URL + display name + color; **no credentials stored**).
- **Validations**: URL format https; test connection calls `/api/v1/health/ready` + `/auth/me`.

### S05 Databases
*R1 scope (PD-133)*: only what the R1 REST API supports; the omitted components are listed in PD-133 (S05–S08).
- **Components**: grid (name, collections, size, ranges, replication, survival goal, auto-index mode), create dialog (name, replicas, survival, placement/home region, auto-index mode), edit settings, drop (typed confirmation).
- **Validations**: name rules (system-overview §9). **Errors**: 1031, 4002. **Empty**: CTA create.

### S06 Collections (and tables, time series)
- **Components**: grid (name, kind, docs (estimate), size, indexes, compression, TTL, revisions, CDC images), create wizard with kind selector: *document* (shard key hashed/range + fields, compression, validator editor with JSON Schema helper & test-against-sample, revisions, TTL default, pre/post images), *table* (partition key builder, clustering key with order, static columns, counter columns, default TTL), *timeseries* (time field, meta field, granularity, retention); edit settings; stats panel (size per range, distribution chart); split points (advanced).
- **Validations**: kind-specific required fields; immutable fields disabled on edit (shard key, partition key).
- **Errors**: 1031, 1033 (schema change in progress — shows job link).

### S07 Document explorer
- **Purpose**: browse/filter documents of a collection/table/time series.
- **Components**: filter bar (simple field/operator/value builder **or** RGQL WHERE text with autocomplete), sort & projection pickers, view switch (grid with dynamic columns inferred from sampled schema / tree / raw JSON), keyset pagination (continuation tokens) with page size, consistency selector (advanced), "schema analysis" panel (field frequency & types from sample of 1000 docs), time-series mode: chart of selected fields over time with `time_bucket` aggregation.
- **Interactions**: row click → S08; multi-select → bulk delete / export selection; copy as JSON; open in query editor (generates RGQL).
- **Validations**: filter syntax validated server-side via `explain` dry-run; errors highlighted.
- **Loading**: skeleton rows; streaming render as batches arrive. **Empty**: "No documents match" + clear filter.
- **Responsive**: grid → card list < 960 px. **A11y**: `role=grid`, keyboard row navigation, column header sort buttons labelled.

### S08 Document editor
- **Components**: Monaco JSON editor with extended-JSON schema hints (validator-aware completion when a validator exists), form view for flat docs, metadata panel (`_id`, `_rev`, timestamps, expiry, size), tabs: **Revisions** (list, diff viewer side-by-side, revert), **Counters** (list, increment/decrement, delete), **Conflicts** (XDC revision_conflict resolution: choose/merge), **Change history** (CDC events for this key within retention).
- **Functions**: insert new, replace, patch, delete (confirm), duplicate, optimistic concurrency via `If-Match: _rev` (on 2009 offers reload/diff/overwrite).
- **Validations**: JSON syntax live; size estimate vs 16 MiB; `_id` immutable on edit; validator errors mapped to paths.
- **Errors**: 1005 duplicate `_id`, 1006 validation (path highlighted), 2009 precondition.
- **A11y**: editor has accessible mode (Monaco `accessibilitySupport: on`), form alternative.
- *Delivered (M8a lane CR)*: the **Revisions** tab (newest first with `_rev` / `_updatedAt`; side-by-side line diff of a revision against the current document, user fields only, `<del>`/`<ins>` and −/+ gutter marks; revert with confirmation, needs `update` + `insert`; the empty state shows the `ALTER COLLECTION … SET REVISIONS` statement), the **Counters** tab (list, increment/decrement by an integer step, delete with confirmation, "add counter" = increment of a new name; writes hidden without `update`) and, on S07, the **revision bin** dialog with restore (PD-282, PD-283, PD-320; `gui/e2e/history.spec.ts`). The Conflicts and Change history tabs are not part of this lane.

### S09 Query editor & results
- **Components**: tabs of query documents (persisted per user in browser), Monaco with RGQL grammar (highlighting, autocomplete of databases/collections/fields from schema sample/functions, signature help, error squiggles from server parse errors), parameter panel (JSON values per `$param`), options (consistency, max time, allow disk use, transaction mode), run/run selection/explain/explain analyze/cancel, history (last 200, searchable), saved queries (server-side per user in `/sys` user prefs).
- **Results**: grid/tree/JSON/chart views; stats (duration, docs examined/returned, index used, staleness for map-reduce); includes panel; warnings; export (JSON/NDJSON/CSV); streaming with "load more".
- **S10 Explain viewer**: plan tree (operators, estimated vs actual rows, time, memory, spills, distributed fragments per range), highlights for collection scans with "Create suggested index" action.
- **Transaction mode**: "Begin" toggles session transaction; banner shows txn id, elapsed time, isolation; Commit/Rollback buttons; warns before navigation away.
- **Validations**: parameters JSON valid; dangerous statements (DROP, DELETE without WHERE) require confirmation.
- **Errors**: syntax errors with line/column jump; runtime errors panel; cancellation acknowledgement.
- **Responsive**: editor above results on narrow screens; options in drawer. **A11y**: run via `Ctrl/Cmd+Enter` documented, results announced ("1,240 rows in 35 ms").
- **R1** (*Provisional (PD-137)*): saved queries, field completion, signature help, tree/chart views and transaction mode wait for their server APIs (or S12); tabs and history keep query text only (no parameter values); cancel ignores the late answer and closes the cursor it opened.

### S11 Indexes
- **Components**: grid per collection (name, kind, fields, unique/sparse/partial, scope, state (building % with ETA), size, ops/s, last used, origin manual/auto), create wizard per kind (secondary/unique/TTL/fulltext with analyzer preview "tokenize sample text"/vector with params/geo/map-reduce with MAP/REDUCE editors and preview on sample), hide/unhide, drop (impact warning if used recently), **Advisor** tab (recommendations with benefit estimate, shape, sample queries; actions create / dismiss / promote auto index), map-reduce staleness indicator, vector index lag & memory.
- **Errors**: 1020, 1022 (with offending ids list), 1023.
- **R1** (*Provisional (PD-138)*): standard and unique indexes only (the kinds the engine builds), no hide/unhide (`ALTER INDEX` not executed), no size/usage columns (not in `IndexJson`), no Advisor tab (PD-126); `/indexes?db=&coll=&fields=` opens the prefilled create form (S10 "Create suggested index").

### S12 Transactions
- **Components**: live list (WebSocket) of active transactions (id, label, user, node, isolation, age, keys written, waiting on → link), filters (age > X, user), detail drawer (lock spans, wait chain graph), kill (confirm). Historical stats chart (commits, aborts by reason, restarts).
- **Empty**: "No active transactions". **A11y**: wait chain also as list.

### S13 Change streams & subscriptions
- **Components**: live change viewer (choose scope, filter, full document mode, pause/resume, max buffered 1000 events, export), subscriptions list (name, query, workers, ack frontier lag, errors), create/edit/delete subscription, reset position (confirm).
- **R1** (*Provisional (PD-357)*): `/changes?db=&coll=` watches one collection over the WebSocket of [protocol.md §4.1](protocol.md#41-websocket-apiv1ws) (one connection per stream; the `rgn_csrf` cookie value travels as `csrf` in the subscribe frame): RGQL filter, "include documents", newest first, at most 1000 rows, a row opens the event as JSON. **Pause** closes the stream and keeps its resume token (of the last event or a later checkpoint); **Resume** opens a new stream after that token, so nothing committed meanwhile is missed or shown twice; a refused or lost stream shows the error panel (RGN code) and, once something was received, the Resume button — no automatic reconnect. The stream state (not watching, connecting, live, paused, stopped) is a `role="status"` label; rows are not announced one by one. `/changes/subscriptions` lists the data subscriptions (name, scope, filter, mode, "behind by" = age of the oldest acknowledged frontier, created), shows one as JSON, creates (name, optional database and collection, filter, single or concurrent with 1–256 partitions) and deletes with typed confirmation; create and delete are offered only to users who may hold `subscription_manage`. Not in R1: export, database and cluster scopes in the viewer, pre-images, workers and errors per subscription, edit, reset position (no API yet, PD-355).

### S14 Users
- **Components**: grid (username, auth mechanisms, roles, status active/locked/disabled, last login, must-change-password), create/edit (password with strength meter or X.509 subject mapping), assign roles (scoped picker), unlock, disable, revoke sessions, delete (typed confirmation; cannot delete self or last `root`).
- **Validations**: username rules `[a-zA-Z0-9_.@-]{1,128}`, password policy.

- **R1** (*Provisional, PD-141*): grants, privileges and inheritance edited as role-reference text (`r`, `r@db`, `r@db.c`; `resource: action, …` per line) with inline validation; no last login, locked state/unlock or session revocation (no API); self and the last `root` protected in the console and by the server (PD-145).

### S15 Roles & permissions
- **Components**: roles list (built-in read-only), role editor (privileges matrix: actions × resource scopes with wildcard support, inherits picker with cycle prevention), "effective privileges" viewer for any user (explains which role grants what).

- **R1** (*Provisional, PD-141*): effective privileges computed in the console from `GET /users/{name}` and `GET /roles`.

### S16 API keys
- Create (name, roles subset, expiry, IP allowlist) → secret shown **once** with copy button; list (prefix, created, last used, expiry); revoke.

- **R1** (*Provisional, PD-141*): no "last used" column (not in the API).

### S17 Configuration / settings
- **Components**: searchable list of dynamic cluster settings (name, value, default, description, scope, last changed by/at), edit with type-aware inputs and validation ranges, diff view & reset to default; zone config editor (YAML/JSON with schema validation) per database/collection; static settings shown read-only per node.
- **Errors**: invalid values rejected inline (server ranges).

- **R1** (*Provisional, PD-144, PD-230*): settings grouped in tabs by topic (General, Network and TLS, Access and security, Request limits, Audit, Storage, Backup; any other section under Other), each edited in place with the input of its `kind` (switch, number with its range, choice list, text, comma-separated list) and saved per tab with "Save changes"; secrets never shown; settings the console may not change are read-only with the reason (`locked`). Static settings are saved to `rustegon.toml` and marked "Waiting for restart"; when any is waiting, the page ends with "Changes waiting for a restart" and the button **Restart the database** (`POST /node/restart`, plain confirmation; the page follows `/health/ready` and reloads; a restart that fell back is shown as an alert). No scope, last changed by/at or zone config editor.
- **1.0 — dedicated Settings area** (ADR-050, DEC-052; replaces the tab layout of R1, keeps its behaviour: inputs by `kind`, ranges, secrets, `locked`, save, restart). FR-GUI-001, FR-GUI-002.
  - **Layout.** Inside `/settings` the main navigation takes its rail layout at every width that would show it expanded; beside it a category column, then the content. Below 960 px the category column becomes a horizontally scrolling row above the content and a setting's input goes under its text.
  - **Categories and routes.** One route per category, `/settings/<id>`; `/settings` redirects to `general`; an unknown id shows the not-found page. Each entry shows the number of its settings and a marker when any of them waits for a restart.

    | Category (`id`) | Groups, in order (configuration keys) |
    |---|---|
    | General (`general`) | Node (`node.*`, `gui.*`, `dev.*`); Logging (`log.*`) |
    | Network and TLS (`network`) | Listeners (`listen.*`); Security (`security.*`); Certificates (`tls.*`) |
    | Access and security (`access`) | Sessions (`auth.session_*`); Credentials (the other `auth.*`); Account lockout (`lockout.*`) |
    | Request limits (`limits`) | General (the other `rate_limit.*`); Sign-in (`rate_limit.auth_*`); Sessions (`rate_limit.session_*`); Requests (`rate_limit.request_*`); Administration (`rate_limit.admin_*`) |
    | Audit (`audit`) | Audit log (`audit.*`) |
    | Storage (`storage`) | Engine (`storage.*` except the two below, `txn.*`, `query.*`, `index.*`); Retention and expiry (`gc.*`, `ttl.*`, `cdc.*`); Import (`import.*`); Encryption at rest (`storage.encryption*`, `storage.kms`) |
    | Cluster (`cluster`) | Membership (`cluster.*`); Ranges (`range.*`); Replication (`raft.*`, `closed_ts.*`); Cross-datacenter replication (`xdc.*`) |
    | Backup (`backup`) | Backup (`backup.*`) |
    | Other (`other`) | every setting matched by no rule above, in one group; hidden when empty |

    A setting goes to the group with the longest matching key prefix. A setting the console has no text for keeps the server's name and description (PD-231) and is placed by the same rules; a category with no setting is not listed.
  - **A setting row.** Label, configuration key (monospace, secondary), description, badges ("Restart required", "Waiting for restart", "Changed" as in R1), the input of its `kind`. Under the input: the default with **Reset** when the value differs from it, and for a setting waiting for a restart the value in use.
  - **Units**, by the key's suffix, on integer settings: `_secs` → "seconds" and, from one minute up, the duration in words in the console's language (`7200` → "2 hours", `5400` → "1 hour 30 minutes"); `_ms` → "milliseconds"; `_size` and `_bytes` → "bytes" and, from 1 KiB up, the binary size (`67108864` → "64 MiB"); `_per_min` → "per minute"; `_per_sec` → "per second". No other key shows a unit. The stored value and the input stay the raw number.
  - **Search.** One field (shortcut `/`) over every category: label, key and description, case-insensitive, in the console's language. While it holds text the content lists the matches grouped by category, and the category column shows match counts; clearing it returns to the category that was open. No match: the empty state.
  - **Unsaved changes.** Edits are kept while moving between categories and search. A bar that stays at the bottom of the view while any exists shows their number, **Discard changes** and **Save changes**; Save sends all of them in one request (the R1 `PATCH /settings`, all or nothing): on a refusal nothing is saved, the error is shown and the edits stay. A changed input is marked with the accent border. Leaving `/settings` or closing the page with unsaved changes asks for confirmation.
  - **Restart.** When any setting waits for a restart, a banner at the top of the content of every category says how many and carries **Restart the database** (the R1 flow, unchanged).
  - **Accessibility.** The category column is a `nav` with `aria-current="page"`; the bar of unsaved changes and the search result count are live regions (`polite`); every input keeps its label and `aria-describedby`.
  - **Tests.** Unit (`settings.spec.ts`, `tc_gui_017_*`): placement of every known setting in one group, unknown setting → Other, the unit conversions above, search across categories, edits kept across categories and saved together. Playwright: a runtime setting changed and saved from its category (`admin.spec.ts`), a static one saved, shown in the restart banner and applied by the restart (`settings.spec.ts`); axe on two categories in both themes (`a11y.spec.ts`). Not covered by a test: the confirmation on leaving with unsaved changes and the `/` shortcut.

### S18 Monitoring & metrics
- **Components**: metric explorer (select metric family, labels, aggregation, node filter, time range up to 24 h from in-process ring; link out to Grafana when configured), predefined boards: Overview, Storage (L0 files, compactions, cache hit, write stalls, disk), Replication (lag, leader counts, snapshots), Transactions, Queries, CDC/XDC lag, Vector/FTS indexes. Alerts list (active alerts evaluated server-side using shipped rules).
- **A11y**: chart data tables; color-independent series markers.

### S19 Cluster overview & nodes
- **1.0** (`/cluster/nodes`, needs `cluster_view`; DEC-059): one read-only table from `GET /cluster/members` and the lease counts of `GET /cluster/ranges`: node, status, role in range 1, peer address, locality, leases. The rest below is 1.x; CPU, memory, disk and uptime need an API first.
- **Components**: topology view (regions → zones → nodes, health colors with text labels), node grid (id, address, locality, version, status live/suspect/dead/draining/decommissioned, uptime, CPU, memory, disk, ranges, leases, clock offset), node detail (stores, metrics, logs link, certificates expiry), actions: drain, decommission (with impact estimate), add node instructions (generated join command/compose snippet).
- **Errors**: actions disabled when they would lose quorum (server pre-check).

### S20 Ranges & replication
- **1.0** (`/cluster/ranges`, needs `cluster_view`; DEC-059): the ranges the answering node holds, read only, those without a leaseholder first, at most 200 rows drawn. Size, load, lag and Raft details need an API first (1.x).
- **Components**: problem ranges summary (unavailable, under-replicated, over-replicated, behind), range explorer (by collection/index: range id, span, replicas with roles, leaseholder, size, QPS, lag), hot ranges (top by QPS/CPU), rebalancing activity, Raft details per range (term, commit, applied, per-replica match index).

### S21 Multi-datacenter & XDC
- **Components**: localities map/list, survival goals per database, placement policies editor, XDC streams (source/target, collections, mode active-passive/active-active, conflict policy, lag/RPO, state), create stream wizard (trust bundle upload, collections selection, initial scan), pause/resume, failover (typed confirmation, shows consistent cut ts), conflicts queue for `revision_conflict` collections.

### S22 Backup & schedules
- **Components**: backups list (id, type full/incremental, scope, start/end ts, size, destination, status, verified), start backup dialog (scope cluster/db/collection, destination picker with credential reference, encryption, compression, incremental base), schedules (cron expression helper, retention policy), verify action, progress with ETA.
- **Validations**: destination test (write/delete probe). **Errors**: destination auth/permission errors surfaced with provider message.

- **Single database** (*Provisional, PD-226*, route `/backup/databases`): pick a user database and a destination, back it up (one compressed `<id>.dbck` file written by the server, PD-227), list the database backups at the destination (id, time, databases, documents) and restore one after a plain confirmation (replaces only the dumped collections; result per collection).
- **Restore a database** (*Provisional, PD-229*, route `/backup/database-restore`): choose a `.dbck` file on the user's computer and restore it after a plain confirmation (`POST /dumps/restore-file?dropExisting=true`): every collection in the file replaces the one of the same name; result per collection.
- **Cluster backups** (*Provisional, PD-761*, route `/backup/cluster`; M13b): destination (a path every node reaches the same way, or `s3://`), databases to include (none = all), type full or "changes since" a listed cluster backup (incremental), Start backup → `POST /cluster-backups`, then the job's state and progress (`GET /backup-jobs/{id}` every second); the cluster backups at the destination (`GET /backups`, `kind = cluster`: id, time, full/incremental, databases, size) with Deep verify and Restore… (a name per database, default `<name>_restored`, → `POST /cluster-restores` with `rename`, job followed the same way). Cluster mode only (a single node answers RGN-2009). The node backup screens list `kind = node` only.
- **R1** (*Provisional, PD-142*): whole-node synchronous backups to an allowed destination, verify, local snapshots; no schedules, retention, scope, encryption/compression choices, incremental, destination probe or backup deletion (no API).

### S23 Restore
- **Wizard**: choose backup (or PITR: backup chain + target timestamp slider within available window), scope & mapping (restore db as new name, collection subset), target cluster (current), options (overwrite requires typed confirmation; default restore into new database names), review, run with progress; post-restore verification summary (doc counts per collection).

- **R1** (ADR-037, *Provisional, PD-143/PD-225*): the default flow restores a backup online, replacing the whole node: destination (prefilled with the allowed destinations), list and pick a backup (`<id>.bak` or a backup directory), a confirmation without typing the id (owner decision 2026-11-17; databases, users and roles are replaced; sessions end; the replaced store is kept as `store.pre-restore-<ts>`), `POST /backups/{id}/restore`, then a live progress panel that follows `GET /health/ready` until the node serves again and sends the user to sign in with the backup's credentials; the last outcome (`GET /restore-status`) is shown on the screen. Snapshot, point-in-time and new-data-directory restores stay offline: for them the screen generates the `rustegon backup restore --into` / `snapshot restore` command (POSIX or PowerShell quoting, secrets only by reference).

### S24 Logs
- **Components**: live tail (WebSocket) and search over node log files (`/api/v1/logs`), filters (node, channel main/security/slow_query, level, text, time range), pause, download range. Structured fields expandable.

### S25 Diagnostics
- **Components**: running queries (kill), slow queries & per-shape stats (with plan link), lock waits & contention hot keys, jobs (all kinds, progress, pause/resume/cancel where supported), problem ranges (link S20), "Generate debug bundle" (`rustegon debug zip` equivalent: selects nodes, redaction always on, download).

### S26 Audit log
- Query audit events (filters: user, event type, outcome, resource, time), export, hash chain verification status (when supported).

### S27 Import / Export
- **Import**: upload NDJSON/JSON array/CSV/BSON dump (chunked, resumable up to 5 GiB from browser; larger via CLI with generated command), mapping (CSV headers → types), mode (insert/upsert/replace, atomic/non-atomic), dry-run on first 100 docs, progress, error report download.
- **Export**: collection or query result to NDJSON/CSV/JSON, streaming download.

## 5. Testing
- Unit (Vitest or Jasmine per Angular 22 default builder; Provisional PD-017) for stores, pipes, utils — coverage ≥ 70 %.
- Component tests (Angular Testing Library) for every shared UI kit component and every feature page (states: loading, empty, error, data).
- Integration tests with mocked API (MSW) for flows (create collection → insert → query).
- **Playwright e2e** against real `rustegond` (Docker) for critical journeys: TC-GUI-001 first-run wizard, 002 login/lockout, 003 CRUD documents with revisions, 004 query editor + explain + create suggested index, 005 transactions mode commit/rollback, 006 users & roles least privilege (UI hides forbidden actions; direct URL shows 403 panel), 007 backup & restore, 008 cluster drain node (3-node compose), 009 change stream live view, 010 import/export … up to TC-GUI-040.
- **Accessibility**: `@axe-core/playwright` on every route in light/dark (zero critical/serious violations), keyboard-only journey tests, screen reader smoke (NVDA manual checklist per release).
- Visual regression (Playwright screenshots) for shared components.
- Performance: Lighthouse CI budgets (§1), grid scroll FPS test with 100k rows.
- Lint: ESLint (angular-eslint, strict TS), `tsc --noEmit` strict, Prettier, stylelint.

## 6. Acceptance
AC-GUI-001: every REST admin operation listed in protocol.md §4 is reachable from at least one screen (checked by an automated route→endpoint coverage map in `gui/e2e/coverage-map.json`); AC-GUI-002: axe zero critical/serious violations, keyboard journeys pass, Lighthouse accessibility ≥ 95.

*Provisional (PD-146), R1:* AC-GUI-001 is checked over every operation of `api/openapi/rustegon-v1.yaml`: each is routed in `coverage-map.json` or listed under `excluded` with a reason (`gui/scripts/check-coverage-map.mjs`, part of `npm test`). AC-GUI-002: axe sweep of every route in light and dark plus keyboard-only journeys in `gui/e2e/a11y.spec.ts`; Lighthouse accessibility measured manually per route at the milestone exit (no Lighthouse CI yet); NVDA checklist manual.
