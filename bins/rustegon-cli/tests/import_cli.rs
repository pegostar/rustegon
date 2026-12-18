// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon import` end to end (M7a, FR-BLK-002, bulk-import.md §7): the real CLI against a
//! real `rustegond` over TLS with SCRAM: NDJSON, JSON array and CSV inputs through the fast
//! path, `--replace-empty`, the refusal of a non-empty target and `--fallback-bulk`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// The server under test is a separate OS process on real time: waiting for it cannot go
// through the sim-api.
#![allow(clippy::disallowed_methods)]

mod common;

use common::{ADMIN_PASSWORD, Daemon, Env, Run, conn};
use serde_json::Value as Json;

fn init(env: &Env) -> String {
    let pw = env.write("admin.pw", &format!("{ADMIN_PASSWORD}\n"));
    env.init(&["--admin-password-file", &pw]).ok();
    pw
}

/// `rustegon <args> <conn> --user admin`.
fn online(env: &Env, daemon: &Daemon, args: &[&str]) -> Run {
    let ca = env.ca();
    let mut v: Vec<&str> = args.to_vec();
    v.extend(conn(env, daemon, &ca));
    v.extend(["--user", "admin"]);
    env.cli(&v, &[("RUSTEGON_PASSWORD", ADMIN_PASSWORD)])
}

fn shell(env: &Env, daemon: &Daemon, script: &str) -> Run {
    online(env, daemon, &["shell", "-c", script])
}

fn rows(env: &Env, daemon: &Daemon, query: &str) -> Vec<Json> {
    shell(env, daemon, query)
        .ok()
        .stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn tc_blk_002_cli_imports_ndjson_json_and_csv_all_at_once() {
    let env = Env::new();
    let pw = init(&env);
    let daemon = env.start(&["--admin-password-file", &pw]);
    shell(&env, &daemon, "CREATE DATABASE shop").ok();

    let nd = env.write(
        "items.ndjson",
        "{\"_id\": 1, \"sku\": \"a\"}\n\n{\"_id\": 2, \"sku\": \"b\"}\n{\"sku\": \"c\"}\n",
    );
    let run = online(
        &env,
        &daemon,
        &["import", "--db", "shop", "--collection", "items", &nd],
    )
    .ok();
    assert!(
        run.stdout.contains("imported shop.items\tdocuments=3"),
        "{}",
        run.stdout
    );
    let got = rows(&env, &daemon, "FROM shop.items SELECT sku ORDER BY sku");
    let skus: Vec<&str> = got.iter().map(|r| r["sku"].as_str().unwrap()).collect();
    assert_eq!(skus, ["a", "b", "c"]);

    // The collection exists now: CREATE is refused, nothing changes.
    let again = online(
        &env,
        &daemon,
        &["import", "--db", "shop", "--collection", "items", &nd],
    )
    .failed();
    assert!(again.stderr.contains("RGN-1031"), "{}", again.stderr);
    // Non-empty target with --replace-empty: refused; --fallback-bulk loads it non-atomically.
    let more = env.write(
        "more.json",
        "[{\"_id\": 10, \"sku\": \"x\"}, {\"_id\": 11, \"sku\": \"y\"}]",
    );
    let refused = online(
        &env,
        &daemon,
        &[
            "import",
            "--db",
            "shop",
            "--collection",
            "items",
            "--replace-empty",
            &more,
        ],
    )
    .failed();
    assert!(refused.stderr.contains("not empty"), "{}", refused.stderr);
    let fallback = online(
        &env,
        &daemon,
        &[
            "import",
            "--db",
            "shop",
            "--collection",
            "items",
            "--replace-empty",
            "--fallback-bulk",
            &more,
        ],
    )
    .ok();
    assert!(
        fallback.stdout.contains("inserted shop.items\tdocuments=2"),
        "{}",
        fallback.stdout
    );
    assert_eq!(rows(&env, &daemon, "FROM shop.items").len(), 5);

    // CSV into an empty collection created beforehand (--replace-empty).
    shell(&env, &daemon, "CREATE COLLECTION shop.people").ok();
    let csv = env.write(
        "people.csv",
        "_id,name,age,vip\n1,\"Rossi, Ada\",36,true\n2,Bo,,false\n",
    );
    online(
        &env,
        &daemon,
        &[
            "import",
            "--db",
            "shop",
            "--collection",
            "people",
            "--replace-empty",
            &csv,
        ],
    )
    .ok();
    let people = rows(&env, &daemon, "FROM shop.people ORDER BY _id");
    assert_eq!(people.len(), 2);
    assert_eq!(people[0]["name"], "Rossi, Ada");
    assert_eq!(people[0]["age"], 36);
    assert_eq!(people[0]["vip"], true);
    assert!(people[1].get("age").is_none(), "{people:?}");
    daemon.stop();
}

/// `rustegon import --presplit N` on a single node (PD-575 (a), PD-602): one node holds one
/// range, so the CLI prints a notice and loads without splitting — for a new (hashed)
/// collection it creates, and for an existing empty range-sharded one (`--replace-empty`,
/// where the server's `not_hashed` answer switches to `_id` quantiles first). An existing
/// collection without `--replace-empty` is refused (`RGN-1031`) before any split; `--presplit
/// 0` is a usage error.
#[test]
fn tc_shd_006_cli_presplit_on_a_single_node_is_a_notice() {
    let env = Env::new();
    let pw = init(&env);
    let daemon = env.start(&["--admin-password-file", &pw]);
    shell(&env, &daemon, "CREATE DATABASE shop").ok();
    let nd = env.write(
        "seq.ndjson",
        &(0..20).fold(String::new(), |s, i| s + &format!("{{\"_id\": {i}}}\n")),
    );
    let import = |coll: &str, extra: &[&str]| {
        let mut args = vec!["import", "--db", "shop", "--collection", coll];
        args.extend_from_slice(extra);
        args.push(&nd);
        online(&env, &daemon, &args)
    };
    let hashed = import("h", &["--presplit", "4"]).ok();
    assert!(
        hashed.stdout.contains("presplit skipped: a single node"),
        "{}",
        hashed.stdout
    );
    assert!(
        hashed.stdout.contains("imported shop.h\tdocuments=20"),
        "{}",
        hashed.stdout
    );

    shell(
        &env,
        &daemon,
        "CREATE COLLECTION shop.r WITH (shard_key = range(_id))",
    )
    .ok();
    let range = import("r", &["--presplit", "4", "--replace-empty"]).ok();
    assert!(
        range.stdout.contains("presplit skipped: a single node"),
        "{}",
        range.stdout
    );
    assert!(
        range.stdout.contains("imported shop.r\tdocuments=20"),
        "{}",
        range.stdout
    );
    assert_eq!(rows(&env, &daemon, "FROM shop.r").len(), 20);

    let exists = import("h", &["--presplit", "4"]).failed();
    assert!(exists.stderr.contains("RGN-1031"), "{}", exists.stderr);
    assert_eq!(rows(&env, &daemon, "FROM shop.h").len(), 20);
    let zero = import("z", &["--presplit", "0"]);
    assert_eq!(zero.code, Some(2), "usage error: {}", zero.stderr);
    assert!(zero.stderr.contains("presplit"), "{}", zero.stderr);
    daemon.stop();
}
