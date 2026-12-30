# Security Architecture

> Status: **Definitive**. Crates: `rustegon-security`, `rustegon-net`. Decisions: ADR-024, ADR-025. Features F26, F27, F28.

## 1. Principles
- **Secure by default**: auth on, TLS mandatory in cluster mode and opt-in on a single node (`security.tls`, ADR-034), encryption at rest offered in init wizard (default **on** with `file` provider when the wizard is used; off when `--no-encryption` explicitly), no default credentials (one exception: the turnkey packages' loopback-only `admin`/`admin` bootstrap account, §2.2, ADR-036), minimal listener exposure (the client listeners bind `127.0.0.1` unless the operator chooses another address: `[listen]` in the configuration file, `rustegon init --listen` or its wizard question, both defaulting to `127.0.0.1`; the container image (`rustegond --config-from-env`) defaults both to `0.0.0.0` so that the published ports are reachable). TLS does not change the bind address (ADR-034: plain text is allowed on any address the operator chooses).
- **Least privilege**: built-in roles narrow; service accounts (backup, monitoring, XDC) get dedicated roles.
- **Defense in depth**: authn → authz on every request → input validation → resource limits → audit.
- **No secrets in logs, URLs, metrics, crash dumps**.

## 2. Authentication

| Mechanism | Use | Details |
|---|---|---|
| SCRAM-SHA-256 (RFC 5802/7677) | Drivers, CLI, GUI login | PBKDF2-HMAC-SHA256, 600 000 iterations (⚙ ≥ 100 000), 16-byte salt; server stores `StoredKey`, `ServerKey`, salt, iterations; channel binding `tls-exporter` (RFC 9266) when supported by client |
| X.509 client certificates | Services, inter-node | Subject CN/SAN mapped to user (`x509:CN=...`); node certs carry `node` role OID |
| API keys | Automation, monitoring scrapers | Format `rgn_<key_id>_<secret 32 B base62>`; stored Argon2id(m=64 MiB, t=3, p=1) hash; scope = roles subset, optional expiry and IP allowlist |
| OIDC (M13) | GUI SSO | Authorization code + PKCE; claims → role mapping; tokens never stored in browser JS-accessible storage |

**Server wiring (M4, `rustegon-server::security`, *Provisional (PD-051)*).** Every request is authenticated by one resolver shared by gRPC and REST: `authorization: Bearer <session token>`, `authorization: ApiKey rgn_…`, or — without `authorization` — the verified client certificate of the connection (nodes → `node:<CN>`; otherwise the enabled `x509:` user); nothing = anonymous, accepted only by `Ping`, `GetServerInfo` and `Authenticate`. API key verifications are cached (Argon2id outcome only, 60 s, keyed by key id + keyed BLAKE3 of the presented key; revocation, expiry, CIDR, owner state and credential epoch re-checked per request); cache misses and failed presentations count against the per-IP authentication rate limit. SCRAM-SHA-256-PLUS is selected by the gs2 header `p=tls-exporter`; the server offers the RFC 9266 exporter on TLS 1.3 connections only. `Authenticate{X509}` returns a session for `x509:` users and a session-less success for node certificates.

**Implementation details (M4, `rustegon-security::authn`, *Provisional (PD-047)*). Unknown, password-less and disabled users go through a complete SCRAM handshake (fake salt derived from a cluster-wide realm secret stored at `0x02 'e' 0x00`, from which the key of continuation tokens is derived too, PD-804) and fail like a wrong password; SCRAM extensions are rejected and the authzid must equal the user. X.509: a certificate carrying the node-role marker — the URI SAN `urn:rustegon:role:node` (`rustegon_common::pki::NODE_ROLE_URI`, node certificate format 2) or, until the legacy removal of ADR-035, the EKU purpose `NODE_ROLE_OID` (format 1) — maps to principal `node:<CN>` with role `node` (the marker is trusted as far as the CA that verified the chain, ADR-035, PD-158); otherwise CN → `x509:CN=<cn>`, or without CN the first SAN → `x509:DNS=…` / `x509:email=…` / `x509:URI=…`; the `x509:` user must exist (no password) and be enabled. API key ids are 12 base62 characters; scope at use = key roles ∩ owner's current roles; the Argon2id cost is stored per key. Record formats (user, API key, session, realm, all format 1) and the password-strength estimator are specified in PD-047 and the module docs.

### 2.1 Sessions
- After authentication the server issues a **session token** (256-bit random, base64url) — stored server-side as BLAKE3 hash in `/sys/sessions` with `{user, created, last_seen, expires, client_info}`; idle timeout 30 min (GUI) / 12 h (drivers, refreshed by activity), absolute timeout 24 h (⚙).
- gRPC: token in `authorization: Bearer` metadata after SASL handshake (`AuthService.Authenticate` bidi). Drivers re-authenticate transparently on `RGN-4005`.
- GUI: token in `HttpOnly; Secure; SameSite=Strict` cookie `rgn_session` + **CSRF** double-submit token header `X-RGN-CSRF` for state-changing requests. Logout revokes server-side.
- Password change / role change / user disable → revokes all sessions of the user.

### 2.2 Bootstrap (no default credentials)
`rustegon init` requires an admin password via interactive prompt (zxcvbn score ≥ 3, length ≥ 12), `--admin-password-file`, or `RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE` (Docker secret). If none given in non-interactive mode, a random 24-char password is generated, written to `<data_dir>/initial-admin-password` (0600), printed once, and the user is flagged `must_change_password`.

**`rustegond` (M4, *Provisional (PD-054)*)** runs the same bootstrap on every start while the store has no user: with `--admin-password-file` / `RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE` (file content minus one line ending, policy-checked), else with a generated password written to `<data_dir>/initial-admin-password` (owner-only: 0600 on Unix, directory ACL on Windows; never overwritten). Only the file's **path** is printed (stdout) and logged, never the password. An `initial-admin-password` file next to a store without users refuses the start (stale file). Restarts of a bootstrapped store do nothing.

**`rustegon init` (M4, *Provisional (PD-058)*)** prepares the node and chooses the password source; the bootstrap itself stays in `rustegond` (one implementation). `--admin-password-file` / `RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE` is policy-checked by `init` and passed to `rustegond --admin-password-file` (the printed next step); a password typed at the `init` prompt (terminal only, no echo, entered twice) is policy-checked and written owner-only to `<data_dir>/admin-password`, passed the same way (delete it after the first start); with neither (`--non-interactive` or no terminal) `rustegond` generates the password into `<data_dir>/initial-admin-password` as above. `init` therefore never prints a password: the "printed once" above is replaced by the owner-only file. The CLI never takes a password or API key from argv (file flag, environment variable or prompt only).

**Turnkey bootstrap (ADR-036, Definitive; FR-SEC-003, FR-INS-001/002).** The one exception to "no default credentials", for the MSI, DEB and RPM first install only: `rustegon init --turnkey` (refused with a non-loopback `--listen` or an admin password file; never asks; prints a warning on stderr) writes `security.turnkey_admin = true`, and `rustegond`'s first start without `--admin-password-file` creates `admin` with the password `admin`, role `root` and `must_change_password` (`AdminPassword::Turnkey`, the only path that skips the password policy). Safeguards: (a) the must-change gate (`Security::admit`, both front ends) refuses everything except authenticate, logout, whoami, ping, server info and change-password with RGN-4002 `reason = password_change_required` until the password is changed, and the change itself is policy-checked (`admin` cannot be kept); (b) at every start, while `admin` is flagged must-change and its credentials still verify `admin`, a client listener on a non-loopback address refuses the start (RGN-1001 `reason = turnkey_password_exposed`); (c) the password is never logged (the server logs that the turnkey account was created, not the password); (d) the console's login of a must-change account opens the change-password screen. Tests: TC-SEC-021 (bootstrap and must-change on REST, gRPC and CLI), TC-SEC-022 (loopback refusal), TC-SEC-023 (warning, logs), TC-SEC-024 (console).

## 3. Authorization (RBAC)

### 3.1 Model
`Privilege = (resource, action)`; `Role = {name, privileges[], inherits[]}`; users have roles (directly or via API key scope). Resources: `cluster`, `database:<db>`, `collection:<db>.<coll>` with wildcard `*`. Evaluation: union of privileges of all effective roles; **deny by default**; no negative privileges (simplicity).

### 3.2 Actions
| Group | Actions |
|---|---|
| Data | `find`, `insert`, `update`, `delete`, `bulk_write`, `aggregate_write` (`OUT`/`MERGE`), `change_stream`, `subscription_manage` |
| Schema | `create_collection`, `drop_collection`, `alter_collection`, `create_index`, `drop_index`, `create_database`, `drop_database` |
| Txn/ops | `txn_kill`, `query_kill`, `query_stats_view` |
| Admin | `user_manage`, `role_manage`, `cluster_view`, `cluster_manage` (nodes, zone configs, settings), `backup`, `restore`, `audit_view`, `diagnostics`, `xdc_manage`, `key_manage` |

### 3.3 Built-in roles
| Role | Scope | Privileges |
|---|---|---|
| `read` | db/coll | `find`, `change_stream` |
| `read_write` | db/coll | `read` + `insert`, `update`, `delete`, `bulk_write`, `aggregate_write` |
| `db_admin` | db | schema actions, `query_stats_view`, `query_kill`, `txn_kill` on own db (`txn_kill` on a database does not reach other users' transactions, which belong to no database: that needs it on `cluster`, DEC-063) |
| `db_owner` | db | `db_admin` + `read_write` + `user_manage`/`role_manage` limited to the db |
| `user_admin` | cluster | `user_manage`, `role_manage` |
| `monitor` | cluster | `cluster_view`, `query_stats_view`, metrics |
| `backup_operator` | cluster | `backup`, `cluster_view`, read of all data via backup API only (M13a: every `BackupService` RPC except `LogicalRestore`, incl. `Dump`, PD-062) |
| `restore_operator` | cluster | `restore` (M13a: `BackupService.LogicalRestore`; ADR-037: `BackupService.RestoreBackup`, the online whole-node restore; snapshot, point-in-time and new-data-directory restores are offline and need file access, PD-062) |
| `cluster_admin` | cluster | all cluster actions except data access |
| `root` | cluster | everything (assigned to the bootstrap admin) |
| `node` | cluster | `cluster_view` only; held by cluster node certificates (`node:<CN>`), never grantable to users or API keys (PD-051) |

Privilege checks happen in the binder (query layer) and in each admin service handler; a **privilege matrix test** enumerates every gRPC/REST endpoint and asserts required privileges (TC-SEC-001).

**Per-RPC rules (*Provisional (PD-051)*).** `rustegon-server::security::RPC_ACCESS` declares the rule of every `rustegon.v1` RPC (anonymous, authenticated self-service, an action at cluster/database/collection level, self-or-`user_manage`, per-statement, filtered listing). The gRPC gate authenticates, applies the per-request rate limits, refuses everything but `ChangePassword`/`WhoAmI`/`Logout` to a principal flagged `must_change_password` (RGN-4002, detail `reason = password_change_required`) and checks cluster-level actions before a handler runs; database/collection actions are checked by the handlers with the request's resource; every denial is audited (`privilege_denied`). A served RPC without a declared rule fails closed. `tests/privilege_matrix.rs` calls every served RPC as anonymous, as a role-less user and as a user holding exactly the required actions. Granting roles requires only `user_manage`, so `user_admin` can grant itself `root` (as in other databases); restrict it accordingly. Database-scoped user management for `db_owner` is not offered by `AdminService` in v1 (it requires `user_manage` on `cluster`). **Self and last `root` (*Provisional (PD-145)*):** `DropUser`/`UpdateUser` refuse dropping or disabling the caller itself (RGN-1001, `details.reason = self`) and any drop, disable or role change that would leave no enabled user holding `root` directly (RGN-1001, `details.reason = last_root`); the check runs in the serializable system transaction of the change.

**Per-statement rule (*Provisional (PD-056)*).** For `QueryService.Execute`/`Explain` (and their REST forms) `rustegon-server::services::privileges::statement_privileges` walks the whole statement AST before binding — every clause, pipeline stage, sub-pipeline, sub-query and expression, across databases — and the service requires each resulting privilege (audited on denial): `find` on every collection read (`FROM` source incl. `FROM ( query )` and `INDEX` sources, `LOOKUP` clauses and stages with their `PIPELINE`, `GRAPH LOOKUP`, `UNION WITH`, `FACET` sub-pipelines, the source of `INSERT … FROM`, `load(id, 'db.coll')` in any expression, the `MAP` query of a map-reduce index, the source of a continuous aggregate); `insert`/`update`/`delete` on write targets (`UPSERT` and `ON CONFLICT DO UPDATE`: `insert` + `update`); `aggregate_write` on `OUT`/`MERGE` targets; the schema action on the database or collection the DDL names; `subscription_manage` + `change_stream` for change subscriptions. A read whose collection is not named statically (`INCLUDE`, `load(id)` or `load` with a computed collection) needs `find` on `cluster` until its target is specified (fail closed). The walk has no catch-all arm: new syntax does not compile until it is classified. Checking before binding means an unauthorized caller cannot probe which collections exist.

## 4. Audit log
- Events: login success/failure, logout, session revocation, privilege denials, user/role/API-key changes, DDL, settings/zone config changes, backup/restore, XDC changes, key operations, GUI data edits (optional `audit.data_writes`).
- Format: JSON lines `{ts, node, event, user, roles, source_ip, resource, action, outcome, details}`; sink `file` (default, separate rotation), `syslog`, or `internal` (system collection, queryable). Tamper evidence: each line includes `prev_hash` (BLAKE3 hash chain per node file) (Provisional, PD-048).
- **Audit record format 1** (*Provisional, PD-048*; `rustegon-security::audit`): one line `{v, seq, ts, node, event, user, roles, source_ip, resource, action, outcome, details, prev_hash}`, every field always present (`null` when not applicable); `v` = 1; `seq` per node from 1 without gaps; `ts` RFC 3339 UTC with milliseconds; `event` one of `login_success`, `login_failure`, `logout`, `session_revoked`, `privilege_denied`, `user_change`, `role_change`, `api_key_change`, `ddl`, `settings_change`, `zone_config_change`, `backup`, `restore`, `xdc_change`, `key_operation`, `unsafe_recovery`, `data_write`, `account_locked`, `account_unlocked`; `outcome` `success` / `failure` / `denied`; `prev_hash` = BLAKE3 in derive-key mode (context `rustegon 2026-11 audit record v1`) of the previous line's exact bytes, 64 zero hex digits for the first record.
- Segments `audit-<first seq, 20 digits>.jsonl`; a new segment starts when the active one would exceed `audit.max_file_size`, and the chain continues across segments. Each record is synced before the audited operation proceeds. On open, a torn tail (bytes after the last newline, never acknowledged) is dropped and the chain continues from the last complete record; a complete line that does not verify refuses the open (evidence is never rewritten).
- Secrets never reach the log: values passed as `Redacted` and values whose detail key ends in `password`, `secret`, `token`, `credential(s)`, `_key` (or is `key`) are written as `‹redacted›` (TC-SEC-004 canary).
- Verification (`audit::verify_dir`, future `rustegon audit verify`) detects edited, inserted, deleted or reordered lines and missing segments. A hash chain alone cannot detect suffix truncation, prefix removal (reported as `first_seq` > 1, which retention also produces) or a full rewrite by someone with write access to every file; the verifier reports `last_seq` and `head_hash` for external anchoring (signed checkpoints are a later decision, PD-048).
- Rate-limit rejections are not audited (they would amplify a flood); lockouts and admin unlocks are (`account_locked`, `account_unlocked`), and so is every kill of a transaction (`transaction_killed`, `outcome = failure` when nothing was killed) or of a query (`query_killed`, likewise).
- Backup/restore (*Provisional (PD-077)*): `BackupService` writes `backup` (`CreateBackup`, `VerifyBackup`, `CreateSnapshot`, `DeleteSnapshot`, `Dump`) and `restore` (`LogicalRestore`) records with `resource = cluster`, `action = backup|restore`, `details.op`, `details.target` (destination, snapshot name or dump scope; never credentials) and `details.phase`: `start` is written durably before the operation runs (an operation that cannot be audited is refused), `end` carries the outcome (`success` with e.g. `backup_id`, `files`, `documents`; `failure` with `error_code`).
- Backup destinations (*Provisional (PD-082)*): server-side destinations of `BackupService` must be `<data_dir>/backups` or lie below an entry of `backup.allowed_destinations` (absolute directories, `s3://bucket[/prefix]` with the same endpoint); `..` is refused, local paths compare by components. Otherwise `RGN-4002` (`details.reason = destination_not_allowed`), audited `privilege_denied`: the `backup` privilege does not let its holder make the server read or write arbitrary paths or buckets (backup-restore.md "Destination allowlist").
- Emission sites (*Provisional (PD-051)*): `login_success` (SCRAM, X.509 login, API key verification on a cache miss — written before the token or access is granted; a login that cannot be audited fails), `login_failure` with `details.reason` and `details.mechanism`, `account_locked`, `logout`, `privilege_denied` (gate and handlers), `user_change`/`role_change`/`api_key_change`/`settings_change` (`details.op`, `details.target`, never secret values), `ddl` (schema changes by RPC or RGQL: `details.op`, `details.target`, success or failure), `xdc_change` (streams created, dropped, failed over), `session_revoked` (password, role or state change of a user, drop), `account_unlocked`, `key_operation` (KEK rotation) after the change committed — if that record cannot be written the error is logged and the committed success is still reported.

### 4.1 Audit settings (`[audit]`)
| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Write the audit log |
| `sink` | `"file"` | Sink (`syslog`, `internal` added with the server) |
| `dir` | `<node.data_dir>/audit` | Segment directory |
| `max_file_size` | 64 MiB (1 MiB–16 GiB) | Segment rotation size |
| `max_files` | `0` (keep all) | Segments kept; oldest removed only after the newest record is durable |
| `data_writes` | `false` | Also audit GUI data edits |

## 5. Transport security
- rustls, TLS 1.3 only by default (⚙ `tls.min_version = "1.2"` allowed for legacy clients), AEAD ciphers only, ECDHE (X25519, P-256). Post-quantum hybrid `X25519MLKEM768` enabled when supported by rustls and client (Provisional). rustls is built with the `ring` provider only (no aws-lc-rs C/asm build), which has no ML-KEM, so the hybrid is **not offered** in v1 (PD-046).
- Inter-node: **mTLS mandatory**, certificate chained to the cluster CA, SAN must contain node address; node id bound to cert fingerprint at join. Implemented for the Raft peer transport (M5, replication.md §2 "Peer transport"): no plain-text mode; the cluster CA is the only trust anchor of the peer port; the peer's node id is the configured id of its certificate's CN (node role required), checked in both directions, and every frame must name that node as sender and this node as receiver or the connection is closed. Until join exists (T10) the binding is the static peer list, not the certificate fingerprint.
- Certificate management: `rustegon cert create-ca | create-node | create-client`; `init` with TLS on (`--tls`, implied by `--import-*` and `--client-user`; wizard "Enable TLS?" default No, ADR-034) generates CA (Ed25519 or ECDSA P-256, 10 y) and node certs (1 y). Node and client certificates are always ECDSA P-256 (1 y); key pairs come from the OS CSPRNG. Node certs (node certificate format 2, ADR-035) carry EKU serverAuth + clientAuth and, besides the address SANs, the URI SAN `urn:rustegon:role:node` that marks the `node` role; format 1 (PD-046: the private EKU OID `2.25.…`, refused by Go's crypto/x509, PD-193) is no longer issued and still accepted on verification until 2027-11-16 at the latest. Client certs carry clientAuth only and no SAN, so they can never carry the node marker (PD-046). Private key files are created owner-only (0600 on Unix; on Windows they inherit the directory ACL, which the deployment restricts to the service account). Hot reload on file change (watch + SIGHUP + 1 h poll); the watch is what meets AC-TLS-003 (1 min), the poll is a fallback. A failed reload keeps serving the previous certificate and logs a warning. Expiry metric `rustegon_cert_expiry_seconds`.
- CLI file layout (*Provisional (PD-058)*): `rustegon init` writes the CA to `<data_dir>/ca/{ca.crt,ca.key}` (outside the directory the server reads, so the signing key can be moved offline) and `<data_dir>/certs/{ca.crt,node.crt,node.key}` (SAN `localhost`, `127.0.0.1`, `::1`, the listen address, `--host`); `rustegon cert create-node --ca <dir> --out <dir> --host …` and `create-client --ca <dir> --user <cn> --out <dir>` copy `ca.crt` into the output directory (a ready `certs_dir`), `rustegon cert show <files>` prints kind and expiry. No CLI command ever overwrites a certificate or key file.
- `[tls]` settings: `cert_file`, `key_file`, `ca_file` (cluster CA), `client_ca_file` (CA for client certificates on the client port, default `ca_file`), `client_cert = "none" | "optional"` (default `none`), `min_version = "1.3" | "1.2"` (default `1.3`), `reload_poll_secs` (default 3600, 1–604 800), `watch_secs` (default 10, 0–3600, 0 = off). In `rustegond` the three paths default to `<security.certs_dir>/node.crt`, `node.key`, `ca.crt` (`certs_dir` default `<data_dir>/certs`).
- Reload in `rustegond` (*Provisional (PD-054)*): the "watch" is a content check of the certificate and key files every `watch_secs` (re-read and byte-compared with the served pair; a changed pair is validated and swapped in for the next handshake on both client listeners). It needs no OS notification API, so it behaves the same on Linux, Windows, network shares and Kubernetes secret volumes. SIGHUP (Unix) triggers an immediate reload; Windows has no equivalent and relies on the check (10 s ≤ the 1 min of AC-TLS-003). `reload_poll_secs` is the period when the check is off. Reads run on the blocking pool; a failed reload keeps the previous certificate and logs an error.
- Listener policy in `rustegond` (ADR-034): `security.tls` (default `false`; `RUSTEGON__SECURITY__TLS`) selects TLS on both client listeners. On a single node `false` means plain text on whatever interface `listen.*` names, with a warning in the log; in cluster mode (M5) `rustegon_net::transport_security` refuses `false` (start fails, `RGN-1001`), so TLS/mTLS is always on there. With `init --tls` the config holds `security.tls = true`. CLI client commands use TLS when `--ca` (`RUSTEGON_CA`) is given, plain text otherwise; `rustegon health` uses HTTPS with `--tls`, `--ca` or `RUSTEGON__SECURITY__TLS=true`.
- HTTP: session and CSRF cookies are `HttpOnly` (session only) and `SameSite=Strict` always, `Secure` only on TLS connections (a browser drops `Secure` cookies received over plain http from non-localhost hosts, ADR-034); HSTS (TLS only, non-localhost; not emitted yet), `Content-Security-Policy` strict for GUI (`default-src 'self'`; Monaco workers allowed via `worker-src 'self' blob:`), `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `frame-ancestors 'none'`.
- Plain text only on a single node (the default there, ADR-034); refused in cluster mode.

## 6. Encryption at rest
See [storage-engine §7](storage-engine.md#7-encryption). Key providers implement:
```rust
pub trait KeyProvider: Send + Sync {
    fn key_id(&self) -> KeyId;
    async fn wrap(&self, dek: &Dek) -> Result<WrappedKey>;
    async fn unwrap(&self, wrapped: &WrappedKey) -> Result<Dek>; // RGN-4006 on failure
}
```
Providers: `file` (32-byte key in file, mode 0600 checked on Unix, ACL warning on Windows), `env` (base64 key), `vault` (Transit engine), `aws-kms`, `azure-kv`, `gcp-kms`. KEK unavailability at startup → node refuses to start. KEK rotation: `rustegon key rotate` (online). Backups are encrypted with a separate backup KEK (may equal cluster KEK).

**M4 implementation (`file` and `env`; *Provisional, PD-057*).** The storage trait is the synchronous `rustegon_storage::encryption::KekProvider` (storage I/O runs on the I/O pool; the async form above is for the M13 network providers).

| Key (`[storage]`) | Default | Meaning |
|---|---|---|
| `encryption` | `none` | `aes-256-gcm` turns encryption at rest on |
| `encryption_key_provider` | `file` | `file` or `env` (KMS providers: M13) |
| `encryption_key_file` | — | `file`: path of the KEK, 32 raw bytes or 64 hex digits (+ optional newline). Required with `file`; refused with `none` or `env` |
| `encryption_key_env` | `RUSTEGON_KEK` | `env`: name of the variable holding the KEK as standard base64 (padding optional, surrounding whitespace ignored); must be a portable name outside `RUSTEGON__*` |

- `file`: on Unix a key file with any group/other permission bit is refused (RGN-4006, "chmod 600"); 0600 and 0400 are accepted. On Windows the ACL is not read (`FileSystem::permission_mode` returns none) and a warning is logged at every start; the deployment restricts the directory ACL (§7).
- `env`: `rustegond` reads the variable from the environment captured at startup and wipes it from that copy; the process environment keeps it (removing variables once threads run is unsound), so deployments that must hide the key from same-user processes use `file` (Docker: a mounted secret).
- Both are one local-key provider with the M1 wrap scheme and KEK id `file:<key check value>` (the prefix is persisted, DEC-016), so the same key may move between a file and a variable without rewrapping any DEK.
- Startup (`rustegond`, before the data directory is touched): a missing, unreadable, malformed or (Unix) exposed key, an unset or malformed variable, a store whose registries were written under another KEK, or an encrypted store started with `encryption = none` refuses the start with `RGN-4006 KeyUnavailable`; the message names the file or variable and the reason, never key material (TC-EAR-003). The KEK id (a check value, not the key) is logged at start.
- What is encrypted on a node (PD-057): SSTs and MANIFESTs (storage-engine.md §7), Raft log segments (format v2: every entry payload sealed, replication.md "Log store format v2"). Plaintext by design: `CURRENT` (a file name), the DEK registries (already sealed under the KEK), the audit log (§4: metadata only, kept readable for verification and SIEM shipping; integrity by the hash chain), the JSON logs (document contents are never logged: index-build errors, which can quote an indexed value, are logged by code only), the file of `security.cursor_token_key_file`, if configured, and `initial-admin-password` (owner-only secrets like `node.key`, not data; the password file must be readable by the operator), TLS files. The runs of spilling queries are sealed with a key per run that is never stored (PD-247, query-engine.md §5). Not present in M4: HNSW snapshots, checkpoints of encrypted stores (refused until the registry copy exists), backups (M13; separate backup KEK). Each must use `KeyManager::new_file_cipher` when it lands.
- A plaintext store switches to encryption when restarted with it (storage-engine.md §7): data written before stays in plaintext SSTs until compaction rewrites them; `rustegond` logs a warning with their count at every start while any remain (`EmbeddedDb::plaintext_sst_count`). Plaintext log segments disappear once their entries are flushed (the graceful-stop checkpoint flushes and purges). Afterwards the store cannot be opened without the key (TC-EAR-004).

### 6.1 KMS providers (M13b lane K; *Provisional (PD-762)*, DEC-045 (1)–(4))
**Model: the KMS protects the local KEK, it is not called per DEK.** The storage wraps a DEK at every registry rewrite (every flush and compaction output) and backups wrap one DEK per job; a network call there would make writes depend on the KMS being reachable. So a KMS provider is one more *source* of the same 32-byte local KEK that `file` and `env` load (§6): at start the node reads `encryption_key_wrapped_file`, asks the KMS once to decrypt it, and from then on wraps and unwraps locally with the M1 scheme. The KEK id stays `file:<key check value>` (DEC-016), so moving a store from `file` to a KMS (or between KMS providers) rewraps no DEK: `rustegon key kms-wrap` encrypts the existing key with the KMS and the node is restarted with the new provider.

| Key (`[storage]`) | Meaning |
|---|---|
| `encryption_key_provider` | adds `vault`, `aws-kms`, `azure-kv`, `gcp-kms`, `dpapi` (Windows) |
| `encryption_key_wrapped_file` | path of the KMS-wrapped KEK (below); required with a KMS provider or `dpapi`, refused otherwise |
| `[storage.kms]` | `address` (Vault: `https://vault:8200`; AWS: optional endpoint override; Azure: `https://<vault>.vault.azure.net`; GCP: optional endpoint override), `key` (Vault Transit key name; AWS key id/ARN/alias; Azure `keys/<name>[/<version>]`; GCP `projects/…/locations/…/keyRings/…/cryptoKeys/…`), `region` (AWS), `ca_file` (PEM bundle, else the OS roots), `credentials_file` (Vault: a file holding the token; AWS: the S3 JSON shape `access_key_id`/`secret_access_key`/`session_token`, required: secrets come by path only, no `AWS_*` variables and no instance-role lookup; Azure: JSON `tenant_id`, `client_id`, `client_secret`; GCP: a service-account JSON key), `timeout_ms` (10 000) |

**Wrapped file v1** (JSON, owner-only like `node.key`): `{"format_version": 1, "provider": "vault", "key": "<as configured>", "kcv": "<16 hex digits of the KEK id>", "ciphertext": "<provider ciphertext, base64>"}`. On start the decrypted key must be 32 bytes and its check value must equal `kcv` (a key from another file, or a KMS returning another plaintext, refuses the start). A newer `format_version` is `RGN-5007`; any KMS failure (unreachable after the request's retries, denied, unknown key, wrong ciphertext) refuses the start with `RGN-4006 KeyUnavailable`, the message naming the provider, the key and the HTTP status, never the credentials (`Redacted`), the token or key material (TC-EAR-005). Once started, the KMS is not needed until the next start; backups and PITR use the same in-memory KEK.

**Clients** (DEC-045 (2)): hand-written REST over the HTTPS client shared with the S3 destination (moved from `rustegon-backup` to `rustegon-net::http`: hyper HTTP/1.1, rustls `ring`, connections from the sim-api `Network`, retries with jittered backoff on 429/5xx/connection errors, `timeout_ms`), no cloud SDK:
- `vault`: Transit `POST /v1/transit/encrypt|decrypt/<key>` with `X-Vault-Token`; tested on OpenBao (DEC-045 (4)).
- `aws-kms`: `TrentService.Encrypt|Decrypt` (JSON 1.1) signed with the shared SigV4 (service `kms`); tested on an emulator in Docker.
- `azure-kv`: `POST {address}/{key}/wrapkey|unwrapkey?api-version=7.4` (`RSA-OAEP-256`), bearer token from the client-credentials flow of `login.microsoftonline.com/<tenant>/oauth2/v2.0/token` (scope `https://vault.azure.net/.default`), requested per operation (a node decrypts once at start); contract tests on the documented request and answer shapes.
- `gcp-kms`: `POST https://cloudkms.googleapis.com/v1/{key}:encrypt|decrypt`, bearer token from a service-account JWT (RS256 with `ring`) exchanged at `token_uri`; contract tests on recorded exchanges.
- `dpapi` (PD-014, DEC-045 (3)): `CryptProtectData`/`CryptUnprotectData` with `CRYPTPROTECT_LOCAL_MACHINE` in one isolated FFI module (the only `unsafe` of the feature), Windows only; `ciphertext` holds the DPAPI blob; elsewhere the setting is refused at start.

**CLI**: `rustegon key kms-wrap --config <rustegon.toml> (--from-file <kek> | --generate) [--out <path>]` reads `[storage]` of the node's own configuration (provider, `kms`, `encryption_key_wrapped_file`; validated as the node validates it), wraps the key, checks that the KMS decrypts it back, and writes the wrapped file owner-only, never overwriting one (a generated key is never written in clear); `rustegon key kms-check --config <rustegon.toml>` does what the node does at start and prints the KEK id. Moving a node from `file` to a KMS: switch `[storage]` to the KMS provider (remove `encryption_key_file`), `kms-wrap --from-file <the old key file>`, restart; nothing is rewrapped.

**As built (2026-12-14, K2)**: `rustegon-security::kms` (`WrappedKek`, `KmsClient`, `load_kek`, `wrap_kek`, `unwrap_kek`) with `vault`; `rustegond` loads a KMS KEK in `encryption_key` before the data directory is touched; `[storage.kms]` in `rustegon-storage::settings::KmsSettings`. Tests: `kms::tests::pd_762_*`, `rustegon-storage` `pd_762_kms_provider_settings`, `rustegon-security/tests/kms_openbao.rs` `tc_ear_005_openbao_wraps_and_unwraps_the_local_kek` and `rustegon-cli/tests/e2e_kms.rs` `tc_ear_005_e2e_node_moves_from_a_key_file_to_vault_and_refuses_without_it` (both against OpenBao v2.7.3 in Docker, `ci-local.sh` docker mode). **K3 (`aws-kms`)**: `kms::aws::AwsKms` (`TrentService.Encrypt/Decrypt`, JSON 1.1, `SigV4` service `kms` from `rustegon-net::http::sigv4`, new `sigv4::amz_date`; endpoint `https://kms.<region>.amazonaws.com` unless `address`), shared `kms::kms_http`; test `rustegon-security/tests/kms_aws_local.rs` `tc_ear_005_aws_kms_emulator_wraps_and_unwraps_the_local_kek` against `nsmithuk/local-kms` (pinned; it does not check signatures, the AWS SigV4 suite vectors do). **K4 (`azure-kv`)**: `kms::azure::AzureKeyVault` (Key Vault 7.4 `wrapkey`/`unwrapkey` with `RSA-OAEP-256`, ciphertext `<version>:<value>` so the unwrap uses the version that wrapped; a client-credentials token per operation from `authority` (credentials JSON `tenant_id`, `client_id`, `client_secret`, `authority`?); errors quote the service's code, never the secret or token); contract test `rustegon-security/tests/kms_azure_contract.rs` `tc_ear_005_azure_key_vault_contract` against a fake written from the documented request/answer shapes (`tests/support/fake_cloud.rs`) — not recorded from a real vault, no account here. **K5 (`gcp-kms`)**: `kms::gcp::GcpKms` (Cloud KMS v1 `:encrypt`/`:decrypt`, the ciphertext names its key version; token from a service-account JWT signed RS256 with `rustls`' `ring` provider, `aud` = `token_uri`, 1 h, traded with `grant_type=…jwt-bearer`, one per operation); tests `kms::gcp::tests::pd_762_rs256_matches_openssl` (deterministic PKCS#1 v1.5 against an OpenSSL signature of a test-only key, `rustegon-security/tests/fixtures/kms/`) and `rustegon-security/tests/kms_gcp_contract.rs` `tc_ear_005_gcp_cloud_kms_contract` (fake from the documented shapes). **K6 (`dpapi`, PD-014)**: `kms::dpapi::Dpapi` (`CryptProtectData`/`CryptUnprotectData`, `CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`, entropy `rustegon.kek.dpapi.v1`, output zeroed before `LocalFree`; the blob is tied to the machine, so a store moves with its plain key file, not the wrapped one; elsewhere than Windows `RGN-4006`); the FFI is the `ffi` submodule, added to the `unsafe` exception list of coding-standards.md; `windows-sys` 0.61 (already in the tree) as a Windows-only dependency of `rustegon-security`. Tests: `kms::dpapi::tests::pd_014_dpapi_round_trip_and_entropy_binding`, `rustegon-cli/tests/e2e_kms.rs` `pd_014_e2e_node_moves_from_a_key_file_to_dpapi` (no service needed: runs in every Windows nextest). The non-Windows build of the module was not compiled here (no Linux target installed): the gate's Linux container builds cover it. **KEK rotation** (`rustegon key rotate`, a new local KEK: every registry rewrapped) is a later step of the lane; a KMS key version rotation needs only `kms-wrap` again on the same KEK (Vault/AWS/GCP/Azure keep old versions able to decrypt).

### 6.2 KEK rotation (M13b lane K7; *Provisional (PD-763)*, AC-EAR-003, TC-EAR-006)
**Online, no data rewrite, no downtime.** A rotation replaces the node's local KEK: every DEK
registry (`keys/registry.enc` of the LSM, `keys/log/` of the Raft/WAL log, `keys/import/`) is
rewritten with each DEK rewrapped under the new KEK; no SST, MANIFEST or log segment is
touched, and the DEK ciphers already in memory keep working, so reads and writes continue.
1. **The operator stages the new key** where the configuration will name it (a new key file,
   or a new `encryption_key_wrapped_file` from `rustegon key kms-wrap --generate`), edits
   `[storage]` to it (PD-230: a static setting, pending), and runs `rustegon key rotate`
   (`AdminService.RotateKek`, REST `POST /api/v1/node/kek/rotate`, privilege `key_manage` of
   the `admin` group on `cluster`; on a cluster, each node rotates its own KEK: the call acts
   on the node that answers it).
2. The node reads its configuration file again (as a PD-230 restart does) and loads the new
   KEK from the **pending** `[storage]` (same code as at start, KMS call included). A pending
   `[storage]` without encryption is `RGN-1001`, a key it cannot load `RGN-4006`. When the
   new id equals the active one the answer is `rotated = false` after completing any registry
   still under an older KEK, so a retried call is idempotent. A node started without a
   configuration file it can read again (container mode) answers `RGN-1001`
   (`details.reason = no_config_file`): it has no online rotation yet.
3. **Chain first**: `keys/previous-keks.enc` is rewritten atomically (temp, fsync, rename,
   fsync dir) adding the old KEK sealed under the new one (format below). From here a restart
   with only the new KEK can read anything the old one protected.
4. The three registries are rewritten under the new KEK, one atomic rewrite each; the shared
   `KeyRing` (the `KekProvider` every component holds) switches its active KEK, so new DEKs,
   new backups and PITR sidecars use the new KEK. The pending storage settings become active.
5. **Crash anywhere**: at open, a registry whose header names a KEK id found in the chain is
   opened with that KEK and rewritten under the active one (the rotation completes); an id in
   neither is `RGN-4006` as before.

**Chain file `keys/previous-keks.enc` v1**: `magic "RGNKCHN\x01" ‖ format u32 = 1 ‖ active
KEK id (len u8 ‖ bytes) ‖ count u32 ‖ (KEK id ‖ wrapped key: len u32 ‖ bytes)* ‖ xxh3-64`, each
wrapped key being the older local KEK wrapped by the *active* KEK (the M1 wrap scheme, AAD
binds the purpose); at every rotation all entries are rewrapped under the new active KEK.
Fixture in `crates/rustegon-storage/tests/fixtures/formats/kek-chain/1/`.

**Old backups**: backups, PITR key sidecars and cluster backups keep the KEK that wrapped their
DEK; a node holding the chain reads them (the `KeyRing` unwraps by KEK id), another node needs
the old key. Retiring old KEKs (`rustegon key rotate --forget-previous`, crypto-shredding of
what only they protect) is a later option.

**As built (2026-12-15, K7a–d)**: `rustegon-storage::encryption::ring`, `EmbeddedDb::rotate_kek`;
`rustegond` builds one `KeyRing` and `KekRotator` (`node.rs`); `RotateKek` / `POST
/api/v1/node/kek/rotate`; `rustegon key rotate`. A backup manifest names the KEK of the DEK
registry its checkpoint wrote (`CheckpointInfo::kek_id`), not a value captured at start, and
an online restore is checked against the KEK active when it is scheduled: the e2e test found
both stale after a rotation. Test: `rustegond/tests/ear.rs`
`tc_ear_006_rustegond_rotates_the_kek_under_writes_and_restarts_with_the_new_key_only`.

## 7. Secrets management
Secrets (KEK files, TLS private keys, KMS credentials, XDC trust bundles) are referenced by **path or provider URI**, never inlined in `rustegon.toml` (config loader rejects keys named `*_password`, `*_secret`, `*_key` with literal values unless `dev.allow_inline_secrets = true`, a development-only switch). Docker: mounted secrets (`/run/secrets`). Windows: files under `%ProgramData%\Rustegon\secrets` with ACL restricted to the service account; optional DPAPI-protected KEK file (`provider = "dpapi"`, Windows only, Provisional PD-014).

## 8. Input validation and API protection
- All inputs validated at the boundary: protobuf size limits (48 MiB), JSON depth/size limits, RGQL AST limits, name validation, UTF-8 validation.
- Parameterized queries only in drivers; GUI query editor sends text + params separately.
- **Rate limiting**: token buckets per (user) and per (source IP) for: authentication (10/min/IP burst 20), session creation, requests (⚙ default unlimited per user; per-IP 2000 req/s), expensive admin ops. Exceeded → `RGN-4003 RateLimited` with `retryAfterMs`. Details (*Provisional, PD-048*): GCRA buckets on the monotonic clock; a request is admitted only if both its user and its IP bucket admit it, and nothing is charged otherwise; `retry_after_ms` (error detail, mapped to `ErrorDetail.retry_after_ms`) is the exact wait rounded up to ≥ 1 ms; buckets are per node, memory bounded by `rate_limit.max_buckets` (full buckets are dropped losslessly first, then those closest to full).
- **Account lockout**: 10 failures / 5 min → locked 15 min (exponential up to 24 h); admin unlock. Details (*Provisional, PD-048*): in memory, per node; sliding window; the n-th consecutive lockout lasts `lock · 2^(n−1)` capped at `max_lock`; a successful login or an admin unlock resets the escalation, which also decays after `max_lock` without a lockout; failures are tracked for any claimed user name, existing or not, so lockout behaviour cannot enumerate users; the lock check happens **before** credential verification, so a locked account gets `RGN-4007 AccountLocked` whatever the presented credentials and a correct password does not unlock it; the error names neither the user nor the remaining time. **Unlock** (2026-12-22, PD-799): `UpdateUser.unlock` (REST `PATCH /users/{name}` `{"unlock": true}`, `rustegon user unlock <name>`, console → Users → Unlock; `user_manage`; audited `account_unlocked`) writes the unlock time as a system record (`0x02 'e' 0x03 user`, v1); a node that is about to refuse a locked account reads it and drops its lock if the lock began before.

### 8.1 Rate limit and lockout settings (`[rate_limit]`, `[lockout]`)
| Key | Default | Meaning |
|---|---|---|
| `rate_limit.enabled` | `true` | Master switch |
| `rate_limit.auth_per_ip_per_min` / `_burst` | 10 / 20 | Authentication per source IP |
| `rate_limit.auth_per_user_per_min` / `_burst` | 0 / 0 | Authentication per claimed user (0 = off; lockout covers users) |
| `rate_limit.session_per_user_per_min` / `_burst` | 30 / 30 | Session creation per user |
| `rate_limit.request_per_ip_per_sec` / `_burst` | 2000 / 2000 | Requests per source IP |
| `rate_limit.request_per_user_per_sec` / `_burst` | 0 / 0 | Requests per user (0 = unlimited) |
| `rate_limit.admin_per_user_per_min` / `_burst` | 60 / 10 | Expensive admin operations per user |
| `rate_limit.max_buckets` | 100 000 | Buckets held in memory per node |
| `lockout.enabled` | `true` | Master switch |
| `lockout.max_failures` | 10 | Failures within the window that lock |
| `lockout.window_secs` | 300 | Sliding window |
| `lockout.lock_secs` | 900 | First lockout duration |
| `lockout.max_lock_secs` | 86 400 | Cap of the doubled duration |
| `lockout.max_tracked` | 100 000 | Names tracked per node (expired, then unlocked-oldest, then soonest-ending locks are evicted) |
- Slowloris and HTTP/2 abuse protections: header size limits, max concurrent streams 256, rapid-reset mitigation (hyper settings), idle connection timeout 5 min.

## 9. Deployment hardening (documented in deployment guides)
Run as dedicated non-root user (`rustegon`), data dir 0700, systemd sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, `CapabilityBoundingSet=` empty), Docker non-root distroless with read-only root FS, firewall only ports 7700/7710/7780, peer port never exposed publicly, NTP required, core dumps disabled by default (`prctl(PR_SET_DUMPABLE, 0)` when EAR enabled).

## 10. Threat model summary (STRIDE)
| Threat | Mitigation |
|---|---|
| Spoofing node | mTLS with cluster CA, cert-bound node id |
| Spoofing user | SCRAM with channel binding, lockout, rate limits |
| Tampering in transit | TLS AEAD |
| Tampering at rest | GCM authentication of blocks; checksums |
| Repudiation | Audit log with hash chain |
| Information disclosure | EAR, RBAC, redaction, CSP, no secrets in URLs |
| DoS | Admission control, rate limits, resource limits, HTTP/2 protections |
| Elevation of privilege | Deny by default, privilege matrix tests, no default creds, fuzzing |

## 11. Tests
TC-SEC-001 privilege matrix (generated from service definitions); TC-SEC-002 SCRAM test vectors & channel binding; TC-SEC-003 no default credentials (fresh install login impossible without init secret); TC-SEC-004 audit completeness; TC-SEC-005 rate limiting; TC-SEC-006 lockout; TC-SEC-007 session revocation on password change; TC-SEC-008 CSRF; TC-SEC-009 secret redaction (log/diag scan for canaries; M4: process-level scan of logs at `trace`, audit, stdout/stderr and `/metrics` after logins, password changes and API key use, `bins/rustegond/tests/observability.rs`, PD-059); TC-SEC-010 fuzz targets; TC-SEC-011…020 (API keys, X.509 mapping, OIDC, custom roles, inheritance cycles rejected, cert hot reload); TC-SEC-021…024 turnkey bootstrap (ADR-036, §2.2): admin/admin must-change on REST, gRPC and CLI, start refused with a non-loopback listener while unchanged, init warning and no password in logs, console forced change; TC-TLS-001…006; TC-EAR-001…006: TC-EAR-001 byte scan of every file under the data directory for 10⁴ plaintext canaries written through the API (after a crash, after replay + index build + queries, after a graceful stop); TC-EAR-002 each KEK provider wraps/unwraps (`file`, `env`, the same key across both); TC-EAR-003 unavailable key (missing/malformed/wrong file or variable, encrypted store without encryption, Unix group-readable key file) → start refused with `RGN-4006`, reason without key material; TC-EAR-004 plaintext store switched to encryption at a restart (old data readable, new data encrypted, no start without the key); TC-EAR-005 KMS providers wrap/unwrap (M13); TC-EAR-006 online KEK rotation without data rewrite (M13, AC-EAR-003). TC-EAR-001…004 are M4 (PD-057).

*Provisional (PD-060)*:
- **TC-SEC-010** — cargo-fuzz targets in `fuzz/` for the network-facing security parsers, with oracles beyond "no panic": `scram_server` (client-first/client-final; no proof verifies against random keys), `request_headers` (gRPC metadata and REST header rules of protocol.md §2, session cookie, CSRF, `If-Match`; a cookie-authenticated unsafe request is admitted only with its CSRF token), `rest_body` (extended-JSON documents/values/params round-trip; the list `filter`/`sort` always yields exactly one query), `continuation_token` (base64url + AES-GCM; a token opens for its owner only), `authorization` (`Bearer`/`ApiKey` parsing and lookup; only the stored session and key authenticate), `x509_identity` (DER → node/`x509:` identity; the node-role reading of `rustegon-security` and `rustegon-net` agree). The oracles (`rustegon-server` module `fuzzing`, feature `fuzzing`) also run on stable in `tc_sec_010_fuzz_smoke_*` over seeds, mutations, random bytes and `fuzz/regressions/<target>/`. Budget per RC: part of NFR-SEC-004's CPU-hour (fuzz/README.md).
- **TC-TLS-006** — certificate validity and negotiated policy on the wire: a client certificate that is expired or not yet valid is refused on the client port and on the peer port; a client refuses a server certificate outside its validity; with `tls.min_version = "1.2"` a TLS 1.2 handshake negotiates only an ECDHE + AEAD suite over X25519/P-256; the gRPC listener refuses an ALPN offer without `h2`.
- **TC-TLS-004 node certificate format (ADR-035)** — issued node certificates carry the URI SAN `urn:rustegon:role:node` and no 2.25 EKU OID, client certificates neither; the committed format-1 (OID) and format-2 (URI SAN) fixtures both map to the node role; a certificate with neither maps to its `x509:` user; a node certificate from another CA is refused by the peer verifier; a Go client (crypto/x509 + crypto/tls) parses a node certificate and completes an mTLS handshake with it against the peer listener (skipped with a message when Go is not installed).
