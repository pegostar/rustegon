// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-EAR-005 / AC-EAR-002 for the `vault` provider (PD-762, DEC-045 (4)): wrap and unwrap the
//! local KEK through a real Transit engine (`OpenBao`, Transit-compatible with `HashiCorp`
//! Vault), and the `RGN-4006` refusals.
//!
//! The test needs a running server and is configured through the environment (skipped with a
//! message otherwise):
//! - `RUSTEGON_TEST_VAULT_ADDR` (`http://127.0.0.1:8200`),
//! - `RUSTEGON_TEST_VAULT_TOKEN` (a token allowed to mount `transit` and manage keys).
//!
//! ```text
//! docker run -d --rm -p 127.0.0.1:8200:8200 -e BAO_DEV_ROOT_TOKEN_ID=… \
//!   -e BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200 \
//!   openbao/openbao@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9
//! RUSTEGON_TEST_VAULT_ADDR=http://127.0.0.1:8200 RUSTEGON_TEST_VAULT_TOKEN=… \
//!   cargo nextest run -p rustegon-security -E 'test(/openbao/)'
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::{path::Path, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::Full;
use rustegon_common::ErrorCode;
use rustegon_net::http::{HttpClient, HttpIo, HttpOptions, HttpRuntime, Origin};
use rustegon_security::kms::{self, KmsIo};
use rustegon_sim_api::{FileSystem, OsRng, Rng as _, StdFileSystem};
use rustegon_storage::{
    encryption::{FileKekProvider, KekProvider, SecretKey},
    settings::{KmsSettings, StorageSettings},
};

struct Bao {
    addr: String,
    token: String,
}

fn bao() -> Option<Bao> {
    let addr = std::env::var("RUSTEGON_TEST_VAULT_ADDR").ok()?;
    let token = std::env::var("RUSTEGON_TEST_VAULT_TOKEN").ok()?;
    Some(Bao { addr, token })
}

/// `POST {addr}{path}` with the root token (test set-up only); the status.
fn admin_post(bao: &Bao, path: &str, body: &str) -> u16 {
    let runtime = HttpRuntime::new("test-bao").unwrap();
    let origin = Origin::parse(&bao.addr).unwrap();
    let host = origin.host_header();
    let client = Arc::new(
        HttpClient::new(
            &runtime,
            origin,
            None,
            HttpIo::production(),
            HttpOptions {
                max_attempts: 3,
                connect_timeout: Duration::from_secs(5),
                request_timeout: Duration::from_secs(10),
            },
            "test".into(),
        )
        .unwrap(),
    );
    let (path, body, token) = (
        path.to_owned(),
        Bytes::from(body.to_owned()),
        bao.token.clone(),
    );
    let c = Arc::clone(&client);
    client
        .run(async move {
            let build = || {
                http::Request::builder()
                    .method("POST")
                    .uri(path.as_str())
                    .header("host", host.as_str())
                    .header("x-vault-token", token.as_str())
                    .header("content-length", body.len().to_string())
                    .body(Full::new(body.clone()))
                    .map_err(|e| std::io::Error::other(e.to_string()))
            };
            c.execute(&build, 1 << 20, &|_| false).await
        })
        .unwrap()
        .unwrap()
        .status
        .as_u16()
}

/// A Transit key `name` (the mount is created once; "already in use" is fine).
fn transit_key(bao: &Bao, name: &str) {
    let _ = admin_post(bao, "/v1/sys/mounts/transit", r#"{"type":"transit"}"#);
    let status = admin_post(bao, &format!("/v1/transit/keys/{name}"), "{}");
    assert!(status == 200 || status == 204, "create key: HTTP {status}");
}

fn write(dir: &Path, name: &str, data: &[u8]) -> String {
    let path = dir.join(name);
    StdFileSystem
        .create_new_private(&path)
        .and_then(|mut f| f.append(data))
        .unwrap();
    path.to_string_lossy().into_owned()
}

fn settings(bao: &Bao, key: &str, token_file: &str, wrapped: &str) -> StorageSettings {
    StorageSettings {
        encryption: "aes-256-gcm".into(),
        encryption_key_provider: "vault".into(),
        encryption_key_wrapped_file: wrapped.into(),
        kms: KmsSettings {
            address: bao.addr.clone(),
            key: key.into(),
            credentials_file: token_file.into(),
            timeout_ms: 5_000,
            ..KmsSettings::default()
        },
        ..StorageSettings::default()
    }
}

fn io() -> KmsIo {
    KmsIo {
        fs: Arc::new(StdFileSystem),
        http: HttpIo::production(),
    }
}

#[test]
fn tc_ear_005_openbao_wraps_and_unwraps_the_local_kek() {
    let Some(bao) = bao() else {
        eprintln!("skipped: RUSTEGON_TEST_VAULT_ADDR / RUSTEGON_TEST_VAULT_TOKEN not set");
        return;
    };
    let key_name = format!("rustegon-{:016x}", OsRng.next_u64());
    transit_key(&bao, &key_name);
    let dir = tempfile::tempdir().unwrap();
    let token = write(dir.path(), "token", format!("{}\n", bao.token).as_bytes());
    let wrapped_path = dir.path().join("kek.wrapped.json");
    let s = settings(&bao, &key_name, &token, &wrapped_path.to_string_lossy());

    // kms-wrap: a fresh KEK wrapped by Transit; the file never holds the key.
    let kek = SecretKey::generate(&OsRng);
    let local = FileKekProvider::from_key(kek.clone());
    let client = kms::client(&s, &io()).unwrap();
    let wrapped = kms::wrap_kek(&s, client.as_ref(), &kek).unwrap();
    assert!(wrapped.ciphertext.starts_with("vault:v1:"), "{wrapped:?}");
    let json = serde_json::to_vec_pretty(&wrapped).unwrap();
    write(dir.path(), "kek.wrapped.json", &json);

    // Node start: one decrypt, the same local KEK id as the file provider would give, and
    // keys wrapped by one open with the other.
    let provider = kms::load_kek(&s, &io()).unwrap();
    assert_eq!(provider.key_id(), local.key_id());
    let dek = SecretKey::generate(&OsRng);
    let unwrapped = local.unwrap(&provider.wrap(&dek, &OsRng).unwrap()).unwrap();
    assert_eq!(unwrapped.expose_secret(), dek.expose_secret());

    // A key rotation in Transit: the v1 ciphertext still decrypts.
    let status = admin_post(&bao, &format!("/v1/transit/keys/{key_name}/rotate"), "{}");
    assert!(status == 200 || status == 204, "rotate: HTTP {status}");
    assert_eq!(kms::load_kek(&s, &io()).unwrap().key_id(), local.key_id());

    // Refusals: RGN-4006 naming the cause, never the token.
    let bad_token = write(dir.path(), "bad-token", b"s.not-a-token");
    let bad = settings(&bao, &key_name, &bad_token, &s.encryption_key_wrapped_file);
    let err = kms::load_kek(&bad, &io()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::KeyUnavailable, "{err}");
    assert!(err.message().contains("HTTP 403"), "{err}");
    assert!(
        !err.message().contains("s.not-a-token"),
        "token leaked: {err}"
    );
    assert!(!err.message().contains(&bao.token), "token leaked: {err}");

    let mut other = s.clone();
    other.kms.key = format!("{key_name}-missing");
    let w2 = kms::WrappedKek {
        key: other.kms.key.clone(),
        ..wrapped.clone()
    };
    other.encryption_key_wrapped_file =
        write(dir.path(), "other.json", &serde_json::to_vec(&w2).unwrap());
    let err = kms::load_kek(&other, &io()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::KeyUnavailable, "{err}");
    assert!(err.message().contains("HTTP 400"), "{err}");

    let mut down = s.clone();
    down.kms.address = "http://127.0.0.1:9".into();
    down.kms.timeout_ms = 500;
    let err = kms::load_kek(&down, &io()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::KeyUnavailable, "{err}");
    assert!(err.message().contains("unreachable"), "{err}");
}
