// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Process-level tests of the `rustegon` CLI against a real `rustegond` (PD-058):
//! `rustegon init` → `rustegond --config` → `rustegon shell`/`user`/`role`/`apikey` over TLS.
//!
//! The harness (building `rustegond`, `rustegon init`, starting and stopping the daemon) is
//! shared with `tests/e2e_backup.rs` in `tests/common/mod.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    // End-to-end scenarios read best as one sequence of CLI calls.
    clippy::too_many_lines
)]
// The server under test is a separate OS process on real time: waiting for it cannot go
// through the sim-api.
#![allow(clippy::disallowed_methods)]

mod common;

use std::time::Duration;

use common::{ADMIN_PASSWORD, Daemon, Env, cli, conn, now_ns, timelines, with};

const ALICE_PASSWORD: &str = "Wr4!nkleZ#90pQuv";
const ALICE_NEW_PASSWORD: &str = "Tm8$haloVx#27nEd";

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

/// TC-TLS-004 / AC-TLS-002 (FR-TLS-002): `rustegon init` produces a CA and node certificate
/// that `rustegond` serves; the shell connects over TLS verified against that CA with the
/// bootstrap admin, inserts and selects (rows as JSON on stdout) and runs interactive
/// transactions (ROLLBACK discards, COMMIT keeps). The password is never printed.
#[test]
fn tc_tls_004_init_rustegond_and_shell_over_tls_end_to_end() {
    let env = Env::new();
    let pw = env.write("admin.pw", &format!("{ADMIN_PASSWORD}\n"));
    let init = env
        .init(&["--admin-password-file", &pw, "--client-user", "app"])
        .ok();
    assert!(
        init.stdout.contains("next: rustegond --config"),
        "{}",
        init.stdout
    );
    assert!(
        init.stdout.contains("--admin-password-file"),
        "{}",
        init.stdout
    );
    let certs = env.data_dir().join("certs");
    for f in [
        certs.join("ca.crt"),
        certs.join("node.crt"),
        certs.join("node.key"),
        certs.join("client-app").join("client.crt"),
        certs.join("client-app").join("client.key"),
        env.data_dir().join("ca").join("ca.crt"),
        env.data_dir().join("ca").join("ca.key"),
    ] {
        assert!(f.is_file(), "{} missing", f.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for key in [
            certs.join("node.key"),
            env.data_dir().join("ca").join("ca.key"),
        ] {
            let mode = std::fs::metadata(&key).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", key.display());
        }
    }
    let shown = env
        .cli(
            &[
                "cert",
                "show",
                &certs.join("node.crt").display().to_string(),
            ],
            &[],
        )
        .ok();
    assert!(shown.stdout.contains("node, expires"), "{}", shown.stdout);
    assert!(shown.stdout.contains("days left"), "{}", shown.stdout);

    let daemon = env.start(&["--admin-password-file", &pw]);
    let ca = env.ca();
    let base = conn(&env, &daemon, &ca);
    let login = [("RUSTEGON_PASSWORD", ADMIN_PASSWORD)];
    let setup = with(
        &with(&["shell"], &base),
        &[
            "--user",
            "admin",
            "-c",
            "CREATE DATABASE shop; CREATE COLLECTION shop.orders; \
             INSERT INTO shop.orders VALUE {_id: 1, item: 'book'}",
        ],
    );
    env.cli(&setup, &login).ok();

    let shell = |script: &str| {
        let mut args = vec!["shell"];
        args.extend(base.iter().copied());
        args.extend(["--user", "admin", "-d", "shop", "-c", script]);
        env.cli(&args, &login)
    };
    let select = shell("FROM orders SELECT _id, item").ok();
    assert_eq!(
        select.stdout.trim(),
        r#"{"_id":1,"item":"book"}"#,
        "{}",
        select.stderr
    );

    shell(
        "BEGIN; INSERT INTO orders VALUE {_id: 2}; ROLLBACK; \
         BEGIN; INSERT INTO orders VALUE {_id: 3}; COMMIT",
    )
    .ok();
    let select = shell("FROM orders SELECT _id ORDER BY _id").ok();
    assert_eq!(
        select.stdout.lines().collect::<Vec<_>>(),
        [r#"{"_id":1}"#, r#"{"_id":3}"#],
        "{}",
        select.stderr
    );
    // A transaction left open by a script is rolled back and reported.
    let open = shell("BEGIN; INSERT INTO orders VALUE {_id: 4}").failed();
    assert!(open.stderr.contains("rolled back"), "{}", open.stderr);
    let select = shell("FROM orders WHERE _id = 4").ok();
    assert_eq!(select.stdout.trim(), "", "{}", select.stderr);
    // A failing statement stops the script with exit 1 and the server's error code.
    let bad = shell("FROM missing_collection; INSERT INTO orders VALUE {_id: 5}").failed();
    assert!(bad.stderr.contains("RGN-"), "{}", bad.stderr);
    assert_eq!(shell("FROM orders WHERE _id = 5").ok().stdout.trim(), "");

    // Another CA does not verify the node: TLS refuses.
    env.cli(
        &[
            "cert",
            "create-ca",
            "--out",
            &env.path("other-ca").display().to_string(),
        ],
        &[],
    )
    .ok();
    let other = env.path("other-ca").join("ca.crt").display().to_string();
    let mut args = vec!["shell", "--host", "127.0.0.1", "--port", &daemon.grpc_port];
    args.extend(["--ca", &other, "--user", "admin", "-c", "FROM shop.orders"]);
    let refused = env.cli(&args, &login).failed();
    assert!(!refused.stdout.contains("book"));

    // The node certificate also carries `localhost`.
    let mut args = vec![
        "shell",
        "--host",
        "127.0.0.1",
        "--tls-server-name",
        "localhost",
    ];
    args.extend(["--port", &daemon.grpc_port, "--ca", &ca, "--user", "admin"]);
    args.extend(["-c", "FROM shop.orders SELECT VALUE item"]);
    let named = env.cli(&args, &login).ok();
    assert!(named.stdout.contains("book"), "{}", named.stdout);

    daemon.stop();
    env.assert_never_printed(ADMIN_PASSWORD);
}

/// FR-SEC-001/002 through the CLI: role create/grant/list, user create/list/grant, the new
/// user's privileges enforced in the shell, self password change (old password rejected
/// afterwards), API key login, revoke and drop. No password or key is printed.
#[test]
fn fr_sec_002_cli_user_role_and_api_key_round_trip() {
    let env = Env::new();
    let pw = env.write("admin.pw", ADMIN_PASSWORD);
    env.init(&["--admin-password-file", &pw]).ok();
    let daemon = env.start(&["--admin-password-file", &pw]);
    let ca = env.ca();
    let base = conn(&env, &daemon, &ca);
    let admin_env = [("RUSTEGON_PASSWORD", ADMIN_PASSWORD)];
    let admin = |cmd: &str, rest: &[&str], extra_env: &[(&str, &str)]| {
        let mut args = vec![cmd];
        args.extend(base.iter().copied());
        args.extend(["--user", "admin"]);
        args.extend_from_slice(rest);
        let mut vars = admin_env.to_vec();
        vars.extend_from_slice(extra_env);
        env.cli(&args, &vars)
    };
    admin(
        "shell",
        &["-c", "CREATE DATABASE shop; CREATE COLLECTION shop.orders"],
        &[],
    )
    .ok();
    admin(
        "shell",
        &["-c", "INSERT INTO shop.orders VALUE {_id: 1}"],
        &[],
    )
    .ok();

    admin(
        "role",
        &["create", "shop_reader", "--privilege", "database:shop=find"],
        &[],
    )
    .ok();
    let granted = admin(
        "role",
        &[
            "grant",
            "shop_reader",
            "--privilege",
            "database:shop=insert",
        ],
        &[],
    )
    .ok();
    assert!(
        granted.stdout.contains("database:shop=find,insert"),
        "{}",
        granted.stdout
    );
    let roles = admin("role", &["list"], &[]).ok();
    assert!(
        roles.stdout.contains("shop_reader\tcustom"),
        "{}",
        roles.stdout
    );
    let revoked = admin(
        "role",
        &[
            "revoke",
            "shop_reader",
            "--privilege",
            "database:shop=insert",
        ],
        &[],
    )
    .ok();
    assert!(
        revoked.stdout.contains("database:shop=find\t")
            || revoked.stdout.trim_end().ends_with("database:shop=find"),
        "{}",
        revoked.stdout
    );

    let new_pw = [("RUSTEGON_NEW_PASSWORD", ALICE_PASSWORD)];
    admin("user", &["create", "alice"], &new_pw).ok();
    admin("user", &["grant", "alice", "--role", "shop_reader"], &[]).ok();
    let users = admin("user", &["list"], &[]).ok();
    assert!(
        users
            .stdout
            .lines()
            .any(|l| l.starts_with("alice\troles=shop_reader")),
        "{}",
        users.stdout
    );

    let alice = |password: &str, script: &str| {
        let mut args = vec!["shell"];
        args.extend(base.iter().copied());
        args.extend(["--user", "alice", "-c", script]);
        env.cli(&args, &[("RUSTEGON_PASSWORD", password)])
    };
    assert_eq!(
        alice(ALICE_PASSWORD, "FROM shop.orders SELECT _id")
            .ok()
            .stdout
            .trim(),
        r#"{"_id":1}"#
    );
    let denied = alice(ALICE_PASSWORD, "INSERT INTO shop.orders VALUE {_id: 2}").failed();
    assert!(denied.stderr.contains("RGN-"), "{}", denied.stderr);

    // Self password change: login with the current one, then only the new one works.
    let mut args = vec!["user"];
    args.extend(base.iter().copied());
    args.extend(["--user", "alice", "passwd"]);
    env.cli(
        &args,
        &[
            ("RUSTEGON_PASSWORD", ALICE_PASSWORD),
            ("RUSTEGON_NEW_PASSWORD", ALICE_NEW_PASSWORD),
        ],
    )
    .ok();
    let old = alice(ALICE_PASSWORD, "FROM shop.orders").failed();
    assert!(
        old.stderr.contains("authentication failed") || old.stderr.contains("RGN-"),
        "{}",
        old.stderr
    );
    alice(ALICE_NEW_PASSWORD, "FROM shop.orders").ok();

    // API key of admin: written to an owner-only file, used instead of a password.
    let key_file = env.path("admin.key").display().to_string();
    let created = admin(
        "apikey",
        &["create", "--secret-file", &key_file, "--description", "ci"],
        &[],
    )
    .ok();
    let key = std::fs::read_to_string(&key_file).unwrap();
    let key = key.trim_end();
    assert!(key.starts_with("rgn_"));
    assert!(!created.text().contains(key));
    let mut args = vec!["shell"];
    args.extend(base.iter().copied());
    args.extend([
        "--api-key-file",
        &key_file,
        "-c",
        "FROM shop.orders SELECT _id",
    ]);
    assert_eq!(env.cli(&args, &[]).ok().stdout.trim(), r#"{"_id":1}"#);
    let key_id = key
        .trim_start_matches("rgn_")
        .split('_')
        .next()
        .unwrap()
        .to_owned();
    let listed = admin("apikey", &["list"], &[]).ok();
    assert!(listed.stdout.contains(&key_id), "{}", listed.stdout);
    admin("apikey", &["revoke", &key_id], &[]).ok();
    env.cli(&args, &[]).failed();

    admin("user", &["revoke", "alice", "--role", "shop_reader"], &[]).ok();
    admin("user", &["drop", "alice"], &[]).ok();
    admin("role", &["drop", "shop_reader"], &[]).ok();
    let users = admin("user", &["list"], &[]).ok();
    assert!(!users.stdout.contains("alice"), "{}", users.stdout);

    daemon.stop();
    for secret in [ADMIN_PASSWORD, ALICE_PASSWORD, ALICE_NEW_PASSWORD, key] {
        env.assert_never_printed(secret);
    }
}

/// PD-058 / TC-TLS-004: `init` never overwrites an initialized node (nothing changes on the
/// second run) and rejects a weak admin password file before writing anything.
#[test]
fn tc_tls_004_init_refuses_to_overwrite_and_checks_the_password_first() {
    let env = Env::new();
    let weak = env.write("weak.pw", "password1234\n");
    let rejected = env.init(&["--admin-password-file", &weak]).failed();
    assert!(rejected.stderr.contains("password"), "{}", rejected.stderr);
    assert!(!env.data_dir().join("ca").exists(), "nothing written");
    assert!(!env.data_dir().join("rustegon.toml").exists());

    env.init(&[]).ok();
    let node_crt = env.data_dir().join("certs").join("node.crt");
    let before = std::fs::read(&node_crt).unwrap();
    let config_before = std::fs::read(env.config()).unwrap();
    let again = env.init(&[]).failed();
    assert!(
        again.stderr.contains("refusing to initialize"),
        "{}",
        again.stderr
    );
    assert_eq!(std::fs::read(&node_crt).unwrap(), before);
    assert_eq!(std::fs::read(env.config()).unwrap(), config_before);

    // `cert create-node` into an existing directory refuses too.
    let ca_dir = env.data_dir().join("ca").display().to_string();
    let certs = env.data_dir().join("certs").display().to_string();
    let refused = env
        .cli(
            &[
                "cert",
                "create-node",
                "--ca",
                &ca_dir,
                "--out",
                &certs,
                "--host",
                "n1",
            ],
            &[],
        )
        .failed();
    assert!(
        refused.stderr.contains("node.key") || refused.stderr.contains("exists"),
        "{}",
        refused.stderr
    );
    assert_eq!(std::fs::read(&node_crt).unwrap(), before);
    // Into a new directory it works and shows a node certificate.
    let fresh = env.path("n2").display().to_string();
    env.cli(
        &[
            "cert",
            "create-node",
            "--ca",
            &ca_dir,
            "--out",
            &fresh,
            "--host",
            "n2.example",
        ],
        &[],
    )
    .ok();
    let shown = env
        .cli(
            &[
                "cert",
                "show",
                &env.path("n2").join("node.crt").display().to_string(),
            ],
            &[],
        )
        .ok();
    assert!(shown.stdout.contains("node, expires"), "{}", shown.stdout);
}

/// FR-SEC-003 / security.md §2.2 with PD-058: without a password source `init` leaves the
/// generation to `rustegond` (path printed, never the password); the generated password logs
/// in with `must_change_password`, `rustegon user passwd` changes it, and the CLI never
/// prints either password.
#[test]
fn fr_sec_003_init_without_password_uses_the_generated_bootstrap() {
    let env = Env::new();
    let init = env.init(&[]).ok();
    assert!(
        init.stdout.contains("initial-admin-password"),
        "{}",
        init.stdout
    );
    let daemon = env.start(&[]);
    assert!(
        daemon
            .stdout()
            .iter()
            .any(|l| l.contains("initial-admin-password")),
        "{:?}",
        daemon.stdout()
    );
    let generated = std::fs::read_to_string(env.data_dir().join("initial-admin-password")).unwrap();
    let generated = generated.trim_end().to_owned();
    let ca = env.ca();
    let base = conn(&env, &daemon, &ca);

    // Before the change only the password change is allowed.
    let mut args = vec!["shell"];
    args.extend(base.iter().copied());
    args.extend(["--user", "admin", "-c", "CREATE DATABASE shop"]);
    let restricted = env
        .cli(&args, &[("RUSTEGON_PASSWORD", &generated)])
        .failed();
    assert!(
        restricted.stderr.contains("must be changed"),
        "{}",
        restricted.stderr
    );

    let mut passwd = vec!["user"];
    passwd.extend(base.iter().copied());
    passwd.extend(["--user", "admin", "passwd"]);
    env.cli(
        &passwd,
        &[
            ("RUSTEGON_PASSWORD", &generated),
            ("RUSTEGON_NEW_PASSWORD", ADMIN_PASSWORD),
        ],
    )
    .ok();
    let done = env
        .cli(&args, &[("RUSTEGON_PASSWORD", ADMIN_PASSWORD)])
        .ok();
    assert!(!done.stderr.contains("must be changed"), "{}", done.stderr);

    daemon.stop();
    env.assert_never_printed(&generated);
    env.assert_never_printed(ADMIN_PASSWORD);
}

/// Usage errors: `--tls-server-name` without `--ca` (TLS is on only with a CA, ADR-034); a
/// password is never read from argv (there is no such flag); no credentials is refused before
/// connecting.
#[test]
fn pd_058_connection_options_and_never_takes_passwords_from_argv() {
    let run = cli(
        &[
            "shell",
            "--port",
            "1",
            "--tls-server-name",
            "n",
            "-c",
            "FROM a.b",
        ],
        &[],
    );
    assert_eq!(run.code, Some(2), "{}", run.stderr);
    assert!(run.stderr.contains("--ca"), "{}", run.stderr);
    let run = cli(&["shell", "--password", "secret"], &[]);
    assert_eq!(run.code, Some(2), "{}", run.stderr);
    let run = cli(&["shell", "--port", "1", "-c", "FROM a.b"], &[]).failed();
    assert!(run.stderr.contains("no credentials"), "{}", run.stderr);
}

/// TC-BKP-001/005/009/013 end to end with the CLI against a real `rustegond` (M13a lane BE;
/// FR-BKP-001/003/004/007, PD-062, PD-068, PD-082): `backup create` to the default
/// `<data_dir>/backups` and `backup list`/`verify --deep`; a destination outside the allowlist
/// is refused (RGN-4002); `snapshot create|list`; `dump` then logical `restore --drop` puts the
/// collection back to the dump; `snapshot restore` is refused while the node runs (RGN-3002)
/// and, with the node stopped, brings back the snapshot's state (the old store kept); `backup
/// restore` fills a new data directory and refuses a non-empty one.
#[test]
fn tc_bkp_001_cli_backup_snapshot_dump_and_restore_against_rustegond() {
    let env = Env::new();
    let pw = env.write("admin.pw", &format!("{ADMIN_PASSWORD}\n"));
    env.init(&["--admin-password-file", &pw]).ok();
    let daemon = env.start(&["--admin-password-file", &pw]);
    let ca = env.ca();
    let base = conn(&env, &daemon, &ca);
    let login = [("RUSTEGON_PASSWORD", ADMIN_PASSWORD)];
    let online = |args: &[&str]| {
        let mut v: Vec<&str> = args.to_vec();
        v.extend(base.iter().copied());
        v.extend(["--user", "admin"]);
        env.cli(&v, &login)
    };
    let shell = |script: &str| {
        let mut args = vec!["shell"];
        args.extend(base.iter().copied());
        args.extend(["--user", "admin", "-c", script]);
        env.cli(&args, &login)
    };
    let ids = || {
        let out = shell("FROM shop.orders SELECT _id ORDER BY _id").ok();
        out.stdout.lines().map(str::to_owned).collect::<Vec<_>>()
    };
    shell(
        "CREATE DATABASE shop; CREATE COLLECTION shop.orders; \
         INSERT INTO shop.orders VALUE {_id: 1}; INSERT INTO shop.orders VALUE {_id: 2}",
    )
    .ok();

    let dest = env.data_dir().join("backups").display().to_string();
    let created = online(&["backup", "create", "--to", &dest]).ok();
    let id = created
        .stdout
        .strip_prefix("created ")
        .and_then(|l| l.split('\t').next())
        .unwrap_or_else(|| panic!("{}", created.stdout))
        .to_owned();
    assert!(
        created.stderr.contains("plaintext"),
        "PD-064 warning: {}",
        created.stderr
    );
    let listed = online(&["backup", "list", "--dest", &dest]).ok();
    assert!(listed.stdout.contains(&id), "{}", listed.stdout);
    env.cli(
        &["backup", "verify", "--dest", &dest, "--id", &id, "--deep"],
        &[],
    )
    .ok();
    let outside = env.path("outside").display().to_string();
    let refused = online(&["backup", "create", "--to", &outside]).failed();
    assert!(refused.stderr.contains("4002"), "{}", refused.stderr);
    assert!(!env.path("outside").exists());

    online(&["snapshot", "create", "--name", "s1"]).ok();
    let snaps = online(&["snapshot", "list"]).ok();
    assert!(snaps.stdout.starts_with("s1\t"), "{}", snaps.stdout);

    let dump_dir = env.path("dump").display().to_string();
    online(&["dump", "--out", &dump_dir]).ok();
    shell("INSERT INTO shop.orders VALUE {_id: 3}").ok();
    assert_eq!(ids().len(), 3);
    online(&["restore", "--from", &dump_dir, "--drop"]).ok();
    assert_eq!(ids(), [r#"{"_id":1}"#, r#"{"_id":2}"#], "dump state back");
    shell("INSERT INTO shop.orders VALUE {_id: 4}").ok();

    // PD-068: an offline restore never runs under a live node.
    let data = env.data_dir().display().to_string();
    let busy = env
        .cli(
            &["snapshot", "restore", "--data-dir", &data, "--name", "s1"],
            &[],
        )
        .failed();
    assert!(busy.stderr.contains("3002"), "{}", busy.stderr);
    daemon.stop();

    let restored = env
        .cli(
            &["snapshot", "restore", "--data-dir", &data, "--name", "s1"],
            &[],
        )
        .ok();
    assert!(
        restored.stdout.contains("store.pre-restore-"),
        "{}",
        restored.stdout
    );
    let into = env.path("restored").display().to_string();
    let r = env
        .cli(
            &[
                "backup", "restore", "--from", &dest, "--id", &id, "--into", &into,
            ],
            &[],
        )
        .ok();
    assert!(r.stdout.contains(&format!("restored {id}")), "{}", r.stdout);
    assert!(env.path("restored").join("store").is_dir());
    let again = env
        .cli(
            &[
                "backup", "restore", "--from", &dest, "--id", &id, "--into", &into,
            ],
            &[],
        )
        .failed();
    assert!(again.stderr.contains("1031"), "{}", again.stderr);

    // The node starts on the snapshot's state: documents 3 and 4 came later.
    let daemon = env.start(&["--admin-password-file", &pw]);
    let base2 = conn(&env, &daemon, &ca);
    let mut args = vec!["shell"];
    args.extend(base2.iter().copied());
    args.extend([
        "--user",
        "admin",
        "-c",
        "FROM shop.orders SELECT _id ORDER BY _id",
    ]);
    let after = env.cli(&args, &login).ok();
    assert_eq!(
        after.stdout.lines().collect::<Vec<_>>(),
        [r#"{"_id":1}"#, r#"{"_id":2}"#],
        "{}",
        after.stderr
    );
    daemon.stop();
}

/// TC-BKP-011 / FR-BKP-006 (PD-765): `backup schedule create|list|delete` against a real
/// `rustegond`. The stored schedule comes back with its next full time; an incremental cron on
/// a single node is refused (RGN-1001), a second schedule on the same destination too
/// (RGN-1031), a destination outside the allowlist (RGN-4002); deleting an unknown name is
/// RGN-1030.
#[test]
fn tc_bkp_011_cli_backup_schedule_create_list_delete_against_rustegond() {
    let env = Env::new();
    let pw = env.write("admin.pw", &format!("{ADMIN_PASSWORD}\n"));
    env.init(&["--admin-password-file", &pw]).ok();
    let daemon = env.start(&["--admin-password-file", &pw]);
    let ca = env.ca();
    let base = conn(&env, &daemon, &ca);
    let login = [("RUSTEGON_PASSWORD", ADMIN_PASSWORD)];
    let online = |args: &[&str]| {
        let mut v: Vec<&str> = args.to_vec();
        v.extend(base.iter().copied());
        v.extend(["--user", "admin"]);
        env.cli(&v, &login)
    };
    let dest = env.data_dir().join("backups").display().to_string();
    let create = |name: &str, dest: &str, extra: &[&str]| {
        let mut v = vec![
            "backup",
            "schedule",
            "create",
            "--name",
            name,
            "--dest",
            dest,
            "--full",
            "0 2 * * SUN",
            "--retention-days",
            "7",
        ];
        v.extend(extra.iter().copied());
        online(&v)
    };

    let created = create("weekly", &dest, &[]).ok();
    assert!(
        created.stdout.starts_with("created weekly\t"),
        "{}",
        created.stdout
    );
    assert!(
        created.stdout.contains("retention_days=7"),
        "{}",
        created.stdout
    );
    assert!(
        !created.stdout.contains("next_full=-"),
        "{}",
        created.stdout
    );

    let inc = create(
        "inc",
        &format!("{dest}/other"),
        &["--incremental", "0 * * * *"],
    )
    .failed();
    assert!(inc.stderr.contains("1001"), "{}", inc.stderr);
    let same_dest = create("again", &dest, &[]).failed();
    assert!(same_dest.stderr.contains("1031"), "{}", same_dest.stderr);
    let outside = env.path("outside").display().to_string();
    let refused = create("outside", &outside, &[]).failed();
    assert!(refused.stderr.contains("4002"), "{}", refused.stderr);

    let listed = online(&["backup", "schedule", "list"]).ok();
    assert_eq!(listed.stdout.lines().count(), 1, "{}", listed.stdout);
    assert!(listed.stdout.starts_with("weekly\t"), "{}", listed.stdout);
    assert!(
        listed.stdout.contains("full=0 2 * * SUN"),
        "{}",
        listed.stdout
    );

    let deleted = online(&["backup", "schedule", "delete", "--name", "weekly"]).ok();
    assert_eq!(deleted.stdout.trim(), "deleted weekly");
    let unknown = online(&["backup", "schedule", "delete", "--name", "weekly"]).failed();
    assert!(unknown.stderr.contains("1030"), "{}", unknown.stderr);
    assert_eq!(online(&["backup", "schedule", "list"]).ok().stdout, "");
    daemon.stop();
}

/// TC-BKP-004 / AC-BKP-002 end to end (M13a lane BF; FR-BKP-002, FR-BKP-004, PD-066, PD-088):
/// a real `rustegond` with `[backup.pitr]` archiving its log to `<data_dir>/backups`; a backup,
/// writes before and after a point in time T; the node stops (its final archiver pass seals and
/// archives the log); `rustegon backup restore --to-time T` picks the backup, replays the
/// archive, and the node started on the restored store holds exactly the state at T, under a new
/// timeline. A target before the backup is refused (RGN-1030), as is `--archive` without
/// `--to-time` (argument error).
#[test]
fn tc_bkp_004_cli_point_in_time_restore_against_rustegond() {
    let env = Env::new();
    let pw = env.write("admin.pw", &format!("{ADMIN_PASSWORD}\n"));
    env.init(&["--admin-password-file", &pw]).ok();
    let backups = env.data_dir().join("backups");
    {
        use std::io::Write as _;
        let mut config = std::fs::OpenOptions::new()
            .append(true)
            .open(env.config())
            .unwrap();
        // A literal TOML string: Windows paths keep their backslashes.
        write!(
            config,
            "\n[backup.pitr]\nenabled = true\ndestination = '{}'\nsegment_interval_secs = 1\n",
            backups.display()
        )
        .unwrap();
    }
    let ca = env.ca();
    let login = [("RUSTEGON_PASSWORD", ADMIN_PASSWORD)];
    let shell = |daemon: &Daemon, script: &str| {
        let mut args = vec!["shell"];
        args.extend(conn(&env, daemon, &ca));
        args.extend(["--user", "admin", "-c", script]);
        env.cli(&args, &login)
    };
    let rows = |daemon: &Daemon| {
        shell(daemon, "FROM shop.orders SELECT _id, v ORDER BY _id")
            .ok()
            .stdout
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };

    let daemon = env.start(&["--admin-password-file", &pw]);
    shell(
        &daemon,
        "CREATE DATABASE shop; CREATE COLLECTION shop.orders; \
         INSERT INTO shop.orders VALUE {_id: 1, v: 'a'}",
    )
    .ok();
    let before_backup = now_ns().to_string();
    std::thread::sleep(Duration::from_millis(50));
    let dest = backups.display().to_string();
    let mut args = vec!["backup", "create", "--to", &dest];
    args.extend(conn(&env, &daemon, &ca));
    args.extend(["--user", "admin"]);
    env.cli(&args, &login).ok();
    shell(
        &daemon,
        "INSERT INTO shop.orders VALUE {_id: 2, v: 'b'}; \
         UPDATE shop.orders SET v = 'a2' WHERE _id = 1",
    )
    .ok();
    // Let a timed roll (1 s) pass so part of the history is archived while the node runs.
    std::thread::sleep(Duration::from_millis(1500));
    shell(&daemon, "INSERT INTO shop.orders VALUE {_id: 3, v: 'c'}").ok();
    std::thread::sleep(Duration::from_millis(100));
    let t = now_ns().to_string();
    std::thread::sleep(Duration::from_millis(100));
    shell(
        &daemon,
        "INSERT INTO shop.orders VALUE {_id: 4, v: 'd'}; \
         UPDATE shop.orders SET v = 'b2' WHERE _id = 2; \
         DELETE FROM shop.orders WHERE _id = 3",
    )
    .ok();
    assert_eq!(
        rows(&daemon),
        [
            r#"{"_id":1,"v":"a2"}"#,
            r#"{"_id":2,"v":"b2"}"#,
            r#"{"_id":4,"v":"d"}"#
        ]
    );
    daemon.stop();
    let old_timelines = timelines(&backups);
    assert_eq!(old_timelines.len(), 1, "{old_timelines:?}");

    let into = env.path("restored").display().to_string();
    let refused = env
        .cli(
            &[
                "backup",
                "restore",
                "--from",
                &dest,
                "--to-time",
                &before_backup,
                "--into",
                &into,
            ],
            &[],
        )
        .failed();
    assert!(refused.stderr.contains("1030"), "{}", refused.stderr);
    let usage = env.cli(
        &[
            "backup",
            "restore",
            "--from",
            &dest,
            "--id",
            "x",
            "--archive",
            &dest,
            "--into",
            &into,
        ],
        &[],
    );
    assert_eq!(usage.code, Some(2), "{}", usage.text());

    let restored = env
        .cli(
            &[
                "backup",
                "restore",
                "--from",
                &dest,
                "--to-time",
                &t,
                "--into",
                &into,
            ],
            &[],
        )
        .ok();
    assert!(
        restored
            .stdout
            .contains(&format!("rolled forward to {t}.0")),
        "{}",
        restored.stdout
    );
    let restored_store = env.path("restored").join("store");
    assert!(
        !restored_store.join("pitr-archive.json").exists(),
        "a restored store starts a new timeline"
    );
    // The node's data directory gets the restored store (the original is kept aside).
    std::fs::rename(env.data_dir().join("store"), env.path("original-store")).unwrap();
    std::fs::rename(&restored_store, env.data_dir().join("store")).unwrap();

    let daemon = env.start(&["--admin-password-file", &pw]);
    assert_eq!(
        rows(&daemon),
        [
            r#"{"_id":1,"v":"a2"}"#,
            r#"{"_id":2,"v":"b"}"#,
            r#"{"_id":3,"v":"c"}"#
        ],
        "exactly the state at T"
    );
    daemon.stop();
    let now = timelines(&backups);
    assert_eq!(
        now.len(),
        2,
        "the restored node archives under a new timeline: {now:?}"
    );
    assert!(now.contains(&old_timelines[0]));
}

/// TC-ENG-005 / TC-ENG-006 through the CLI on one node (PD-777, PD-778; database-engine.md
/// §8.1): `upgrade check` passes for this version, a node claiming the next minor is shown as
/// finalizable, `cluster finalize-upgrade` moves the cluster version, and afterwards
/// `upgrade check` refuses this version.
#[test]
fn tc_eng_005_cli_checks_reports_and_finalizes_an_upgrade() {
    let env = Env::new();
    let pw = env.write("admin.pw", &format!("{ADMIN_PASSWORD}\n"));
    env.init(&["--admin-password-file", &pw]).ok();
    let login = [("RUSTEGON_PASSWORD", ADMIN_PASSWORD)];
    let ca = env.ca();
    let data = env.data_dir().display().to_string();
    let mut fields = env!("CARGO_PKG_VERSION")
        .split('.')
        .map(|f| f.parse::<u16>().unwrap());
    let (major, minor) = (fields.next().unwrap(), fields.next().unwrap());
    let (old, new) = (format!("{major}.{minor}"), format!("{major}.{}", minor + 1));
    let command = |daemon: &Daemon, command: &[&str], tail: &[&str]| {
        let http = daemon.http_port.to_string();
        let mut args = command.to_vec();
        args.extend(conn(&env, daemon, &ca));
        args.extend(["--user", "admin", "--http-port", &http]);
        args.extend_from_slice(tail);
        env.cli(&args, &login)
    };
    let json = |run: &common::Run| -> serde_json::Value {
        serde_json::from_str(run.stdout.lines().next().unwrap()).unwrap()
    };

    let daemon = env.start(&["--admin-password-file", &pw]);
    let check = ["upgrade", "check"];
    let ok = command(&daemon, &check, &["--online", "--data-dir", &data]).ok();
    assert_eq!(ok.stdout.trim(), "ok");
    // The alias of the installation documents.
    command(&daemon, &["upgrade", "preflight"], &["--online"]).ok();
    env.cli(&["upgrade", "check"], &[]).failed();
    let status = command(&daemon, &["cluster"], &["status"]).ok();
    assert_eq!(json(&status)["clusterVersion"], old.as_str());
    assert_eq!(json(&status)["finalizable"], false, "{}", status.stdout);
    assert_eq!(
        command(&daemon, &["cluster"], &["wait-healthy"])
            .ok()
            .stdout
            .trim(),
        "healthy"
    );
    daemon.stop();

    let claim = format!("upgrade.dev_binary_version={new}");
    let daemon = env.start(&["--set", &claim]);
    let status = command(&daemon, &["cluster"], &["status"]).ok();
    assert_eq!(json(&status)["clusterVersion"], old.as_str());
    assert_eq!(json(&status)["binaryVersion"], new.as_str());
    assert_eq!(json(&status)["finalizable"], true, "{}", status.stdout);
    // Not finalized: this version may still take the node back.
    command(&daemon, &check, &["--online"]).ok();
    let done = command(&daemon, &["cluster"], &["finalize-upgrade"]).ok();
    assert_eq!(
        json(&done)["clusterVersion"],
        new.as_str(),
        "{}",
        done.stdout
    );
    assert_eq!(json(&done)["finalizable"], false);
    let refused = command(&daemon, &check, &["--online"]).failed();
    assert!(
        refused.stderr.contains("one minor version at a time"),
        "{}",
        refused.stderr
    );
    daemon.stop();
}

/// TC-OPS-009 (FR-OPS-006, AC-OPS-006; PD-781; system-overview.md §7 "Diagnostics bundle"):
/// `rustegon debug zip` against a node with encryption at rest, after statements, an API key
/// and a failed login: the bundle holds every listed artifact, `manifest.json` records each
/// call (the cluster listings refused by a single node included), the logs are the node's JSON
/// lines, and no entry, decompressed, holds a canary: the admin password, the password of the
/// failed login, the API key or the key encryption key. A bundle never replaces a file.
#[test]
fn tc_ops_009_debug_zip_holds_the_listed_artifacts_and_no_secret() {
    use std::io::Read as _;

    const WRONG_PASSWORD: &str = "Zq3!wrongCanary#77x";
    let env = Env::new();
    let pw = env.write("admin.pw", &format!("{ADMIN_PASSWORD}\n"));
    let kek_path = env.path("kek.key").display().to_string();
    env.init(&[
        "--admin-password-file",
        &pw,
        "--encryption",
        &format!("file:{kek_path}"),
    ])
    .ok();
    let kek = std::fs::read_to_string(&kek_path)
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(kek.len(), 64);
    let daemon = env.start(&["--admin-password-file", &pw]);
    let ca = env.ca();
    let base = conn(&env, &daemon, &ca);
    let login = [("RUSTEGON_PASSWORD", ADMIN_PASSWORD)];
    let admin = |command: &[&str], rest: &[&str]| {
        let mut args = command.to_vec();
        args.extend(base.iter().copied());
        args.extend(["--user", "admin"]);
        args.extend_from_slice(rest);
        env.cli(&args, &login)
    };
    admin(
        &["shell"],
        &["-c", "CREATE DATABASE shop; CREATE COLLECTION shop.orders"],
    )
    .ok();
    admin(
        &["shell"],
        &["-c", "INSERT INTO shop.orders VALUE {_id: 1}"],
    )
    .ok();
    let key_file = env.path("admin.key").display().to_string();
    admin(
        &["apikey"],
        &["create", "--secret-file", &key_file, "--description", "ci"],
    )
    .ok();
    let api_key = std::fs::read_to_string(&key_file)
        .unwrap()
        .trim()
        .to_owned();
    let mut wrong = vec!["shell"];
    wrong.extend(base.iter().copied());
    wrong.extend(["--user", "admin", "-c", "FROM shop.orders"]);
    env.cli(&wrong, &[("RUSTEGON_PASSWORD", WRONG_PASSWORD)])
        .failed();

    let http = daemon.http_port.to_string();
    let out = env.path("bundle.zip").display().to_string();
    let zip_args = ["--http-port", &http, "--out", &out];
    let made = admin(&["debug", "zip"], &zip_args).ok();
    assert_eq!(made.stdout.trim(), out);
    let again = admin(&["debug", "zip"], &zip_args).failed();
    assert!(again.stderr.contains("bundle.zip"), "{}", again.stderr);

    let mut archive = zip::ZipArchive::new(std::fs::File::open(&out).unwrap()).unwrap();
    let mut entries = std::collections::BTreeMap::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).unwrap();
        let full = file.name().unwrap().into_owned();
        let (top, name) = full.split_once('/').unwrap();
        assert!(top.starts_with("rustegon-debug-"), "{top}");
        let name = name.to_owned();
        let mut body = Vec::new();
        file.read_to_end(&mut body).unwrap();
        entries.insert(name, body);
    }
    let names: Vec<&str> = entries.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "cluster-members.json",
            "cluster-ranges.json",
            "cluster-version.json",
            "databases.json",
            "health-ready.json",
            "logs.ndjson",
            "manifest.json",
            "metrics.txt",
            "restore-status.json",
            "server-info.json",
            "settings.json",
        ]
    );
    let manifest: serde_json::Value = serde_json::from_slice(&entries["manifest.json"]).unwrap();
    assert_eq!(manifest["bundleFormat"], 1);
    let recorded = manifest["entries"].as_array().unwrap();
    assert_eq!(recorded.len(), 10, "{manifest}");
    for entry in recorded {
        // A single node refuses the two cluster listings; the bundle records it and goes on.
        let single = matches!(
            entry["file"].as_str().unwrap(),
            "cluster-members.json" | "cluster-ranges.json"
        );
        assert_eq!(entry["status"], if single { 412 } else { 200 }, "{entry}");
    }
    for json in [
        "settings.json",
        "server-info.json",
        "cluster-version.json",
        "databases.json",
    ] {
        serde_json::from_slice::<serde_json::Value>(&entries[json])
            .unwrap_or_else(|e| panic!("{json}: {e}"));
    }
    let logs = String::from_utf8(entries["logs.ndjson"].clone()).unwrap();
    assert!(
        logs.contains("rustegond started"),
        "{} bytes of logs",
        logs.len()
    );
    for line in logs.lines() {
        serde_json::from_str::<serde_json::Value>(line).unwrap_or_else(|e| panic!("{line}: {e}"));
    }
    assert!(
        String::from_utf8_lossy(&entries["metrics.txt"]).contains("# EOF"),
        "metrics are not OpenMetrics text"
    );
    for (canary, what) in [
        (ADMIN_PASSWORD, "the admin password"),
        (WRONG_PASSWORD, "the password of the failed login"),
        (api_key.as_str(), "the API key"),
        (kek.as_str(), "the key encryption key"),
    ] {
        for (name, body) in &entries {
            assert!(
                !String::from_utf8_lossy(body).contains(canary),
                "{name} holds {what}"
            );
        }
    }
    daemon.stop();
}

/// NFR-USE-003: the settings reference needs no server and no configuration.
#[test]
fn nfr_use_003_config_reference_prints_every_section() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rustegon"))
        .args(["config", "reference"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("## [listen]"), "{text}");
    assert!(text.contains("| `gc.ttl_secs` | integer 600"), "{text}");
}
