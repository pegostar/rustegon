// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-EAR-005 end to end with `rustegond` (PD-762, FR-EAR-002, AC-EAR-002): an encrypted node
//! moves from the `file` key provider to `vault` (`OpenBao` Transit) without rewrapping
//! anything, reads its data back, and refuses to start with `RGN-4006` when the KMS cannot be
//! reached; no token or key ever reaches the CLI or node output.
//!
//! Needs `RUSTEGON_TEST_VAULT_ADDR` (plain `http://`, as the `OpenBao` dev server) and
//! `RUSTEGON_TEST_VAULT_TOKEN`; skipped with a message otherwise (see
//! `rustegon-security/tests/kms_openbao.rs` for the container).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::too_many_lines
)]
// The server under test is a separate OS process on real time.
#![allow(clippy::disallowed_methods)]

mod common;

use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    process::Stdio,
};

use common::{ADMIN_PASSWORD, Daemon, Env, Run, clean, conn, rustegond};
use rustegon_sim_api::{FileSystem as _, OsRng, Rng as _, StdFileSystem};

const CANARY: &str = "E2E-KMS-CANARY";

fn vault() -> Option<(String, String)> {
    Some((
        std::env::var("RUSTEGON_TEST_VAULT_ADDR").ok()?,
        std::env::var("RUSTEGON_TEST_VAULT_TOKEN").ok()?,
    ))
}

/// Plain-HTTP `POST` to the dev server (set-up only); the status code.
fn post(addr: &str, token: &str, path: &str, body: &str) -> u16 {
    let host = addr.trim_start_matches("http://").trim_end_matches('/');
    let mut s = TcpStream::connect(host).unwrap();
    write!(
        s,
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Vault-Token: {token}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    answer.split(' ').nth(1).unwrap().parse().unwrap()
}

fn shell(env: &Env, daemon: &Daemon, script: &str) -> Run {
    let ca = env.ca();
    let mut v = vec!["shell"];
    v.extend(conn(env, daemon, &ca));
    v.extend(["--user", "admin", "-c", script]);
    env.cli(&v, &[("RUSTEGON_PASSWORD", ADMIN_PASSWORD)])
}

/// Replaces `[storage]` of the node's configuration with `storage`.
fn set_storage(env: &Env, storage: toml::Table) {
    let text = std::fs::read_to_string(env.config()).unwrap();
    let mut root: toml::Table = toml::from_str(&text).unwrap();
    root.insert("storage".into(), toml::Value::Table(storage));
    std::fs::write(env.config(), toml::to_string(&root).unwrap()).unwrap();
}

fn private_file(env: &Env, name: &str, content: &str) -> std::path::PathBuf {
    let path = env.path(name);
    StdFileSystem
        .create_new_private(&path)
        .and_then(|mut f| f.append(content.as_bytes()))
        .unwrap();
    path
}

#[test]
fn tc_ear_005_e2e_node_moves_from_a_key_file_to_vault_and_refuses_without_it() {
    let Some((addr, root_token)) = vault() else {
        eprintln!("skipped: RUSTEGON_TEST_VAULT_ADDR / RUSTEGON_TEST_VAULT_TOKEN not set");
        return;
    };
    let key_name = format!("rustegon-e2e-{:016x}", OsRng.next_u64());
    let _ = post(
        &addr,
        &root_token,
        "/v1/sys/mounts/transit",
        r#"{"type":"transit"}"#,
    );
    let status = post(
        &addr,
        &root_token,
        &format!("/v1/transit/keys/{key_name}"),
        "{}",
    );
    assert!(status == 200 || status == 204, "create key: HTTP {status}");

    let env = Env::new();
    let pw = env.write("admin.pw", &format!("{ADMIN_PASSWORD}\n"));
    env.init(&["--admin-password-file", &pw]).ok();
    let word = || OsRng.next_u64();
    let kek_hex = format!(
        "{:016x}{:016x}{:016x}{:016x}",
        word(),
        word(),
        word(),
        word()
    );
    let key_path = private_file(&env, "kek.key", &format!("{kek_hex}\n"));
    let token_path = private_file(&env, "vault.token", &root_token);
    let wrapped_path = env.path("kek.wrapped.json");

    // 1. The node starts with the file provider and stores a document.
    let mut file_storage = toml::Table::new();
    file_storage.insert("encryption".into(), "aes-256-gcm".into());
    file_storage.insert(
        "encryption_key_file".into(),
        key_path.display().to_string().into(),
    );
    set_storage(&env, file_storage);
    let daemon = env.start(&["--admin-password-file", &pw]);
    shell(
        &env,
        &daemon,
        &format!(
            "CREATE DATABASE shop; CREATE COLLECTION shop.log; \
             INSERT INTO shop.log VALUE {{_id: 1, note: '{CANARY}'}}"
        ),
    )
    .ok();
    let mut output = daemon.stop();

    // 2. The operator switches the configuration to vault and wraps the same key.
    let mut kms = toml::Table::new();
    kms.insert("address".into(), addr.clone().into());
    kms.insert("key".into(), key_name.clone().into());
    kms.insert(
        "credentials_file".into(),
        token_path.display().to_string().into(),
    );
    let mut vault_storage = toml::Table::new();
    vault_storage.insert("encryption".into(), "aes-256-gcm".into());
    vault_storage.insert("encryption_key_provider".into(), "vault".into());
    vault_storage.insert(
        "encryption_key_wrapped_file".into(),
        wrapped_path.display().to_string().into(),
    );
    vault_storage.insert("kms".into(), toml::Value::Table(kms.clone()));
    set_storage(&env, vault_storage.clone());
    let config = env.config();
    let key_arg = key_path.display().to_string();
    let wrap_args = [
        "key",
        "kms-wrap",
        "--config",
        &config,
        "--from-file",
        &key_arg,
    ];
    let wrapped = env.cli(&wrap_args, &[]).ok();
    assert!(
        wrapped.stdout.contains("KEK id file:"),
        "{}",
        wrapped.stdout
    );
    let kek_id = wrapped
        .stdout
        .trim_end()
        .rsplit(' ')
        .next()
        .unwrap()
        .to_owned();
    let text = std::fs::read_to_string(&wrapped_path).unwrap();
    assert!(text.contains("\"ciphertext\": \"vault:v1:"), "{text}");
    assert!(!text.contains(&kek_hex), "the wrapped file holds the key");
    // A second kms-wrap never overwrites the file.
    env.cli(&wrap_args, &[]).failed();
    let checked = env
        .cli(&["key", "kms-check", "--config", &config], &[])
        .ok();
    assert!(
        checked.stdout.trim_end().ends_with(&kek_id),
        "{}",
        checked.stdout
    );

    // 3. The node starts with vault (no key file anywhere) and reads its data.
    std::fs::remove_file(&key_path).unwrap();
    let daemon = env.start(&["--admin-password-file", &pw]);
    let rows = shell(&env, &daemon, "FROM shop.log SELECT note").ok();
    assert!(rows.stdout.contains(CANARY), "{}", rows.stdout);
    output.push_str(&daemon.stop());

    // 4. The KMS cannot be reached: the start is refused with RGN-4006.
    let mut down = kms;
    down.insert("address".into(), "http://127.0.0.1:9".into());
    down.insert("timeout_ms".into(), 500.into());
    vault_storage.insert("kms".into(), toml::Value::Table(down));
    set_storage(&env, vault_storage);
    let refused = clean(rustegond())
        .args(["--config", &config])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(
        stderr.contains("4006") && stderr.contains("unreachable"),
        "{stderr}"
    );
    output.push_str(&stderr);
    output.push_str(&String::from_utf8_lossy(&refused.stdout));

    // No token or key in any output.
    env.record(&output);
    env.assert_never_printed(&root_token);
    env.assert_never_printed(&kek_hex);
}

/// PD-014 / DEC-045 (3): the same move to `dpapi` (no service, Windows only): the node reads
/// its data with only the DPAPI-wrapped key file, which holds no key bytes in clear.
#[cfg(windows)]
#[test]
fn pd_014_e2e_node_moves_from_a_key_file_to_dpapi() {
    let env = Env::new();
    let pw = env.write("admin.pw", &format!("{ADMIN_PASSWORD}\n"));
    env.init(&["--admin-password-file", &pw]).ok();
    let word = || OsRng.next_u64();
    let kek_hex = format!(
        "{:016x}{:016x}{:016x}{:016x}",
        word(),
        word(),
        word(),
        word()
    );
    let key_path = private_file(&env, "kek.key", &format!("{kek_hex}\n"));
    let wrapped_path = env.path("kek.dpapi.json");

    let mut file_storage = toml::Table::new();
    file_storage.insert("encryption".into(), "aes-256-gcm".into());
    file_storage.insert(
        "encryption_key_file".into(),
        key_path.display().to_string().into(),
    );
    set_storage(&env, file_storage);
    let daemon = env.start(&["--admin-password-file", &pw]);
    shell(
        &env,
        &daemon,
        &format!(
            "CREATE DATABASE shop; CREATE COLLECTION shop.log; \
             INSERT INTO shop.log VALUE {{_id: 1, note: '{CANARY}'}}"
        ),
    )
    .ok();
    let mut output = daemon.stop();

    let mut dpapi_storage = toml::Table::new();
    dpapi_storage.insert("encryption".into(), "aes-256-gcm".into());
    dpapi_storage.insert("encryption_key_provider".into(), "dpapi".into());
    dpapi_storage.insert(
        "encryption_key_wrapped_file".into(),
        wrapped_path.display().to_string().into(),
    );
    set_storage(&env, dpapi_storage);
    let config = env.config();
    let key_arg = key_path.display().to_string();
    env.cli(
        &[
            "key",
            "kms-wrap",
            "--config",
            &config,
            "--from-file",
            &key_arg,
        ],
        &[],
    )
    .ok();
    let text = std::fs::read_to_string(&wrapped_path).unwrap();
    assert!(text.contains("\"provider\": \"dpapi\""), "{text}");
    assert!(!text.contains(&kek_hex), "the wrapped file holds the key");

    std::fs::remove_file(&key_path).unwrap();
    let daemon = env.start(&["--admin-password-file", &pw]);
    let rows = shell(&env, &daemon, "FROM shop.log SELECT note").ok();
    assert!(rows.stdout.contains(CANARY), "{}", rows.stdout);
    output.push_str(&daemon.stop());
    env.record(&output);
    env.assert_never_printed(&kek_hex);
}
