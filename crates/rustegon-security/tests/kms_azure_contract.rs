// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-EAR-005 contract test of the `azure-kv` provider (PD-762, DEC-045 (1)): the requests the
//! client sends and the answers it accepts or refuses, against a fake written from the
//! documented shapes of the Microsoft Entra client-credentials token endpoint and the Key Vault
//! 7.4 `wrapkey`/`unwrapkey` operations (not recorded from a real vault: no Azure account is
//! available here; a real smoke test stays open before 1.0, DEC-045 (1)).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use base64::Engine as _;
use rustegon_common::ErrorCode;
use rustegon_net::http::HttpIo;
use rustegon_security::kms::{self, KmsIo};
use rustegon_sim_api::{FileSystem, OsRng, StdFileSystem};
use rustegon_storage::{
    encryption::{FileKekProvider, KekProvider, SecretKey},
    settings::{KmsSettings, StorageSettings},
};
use support::fake_cloud::{FakeCloud, Seen};

const TENANT: &str = "11111111-2222-3333-4444-555555555555";
const CLIENT: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const SECRET: &str = "s3cr3t+with/odd=chars never printed";
const TOKEN: &str = "eyJ0eXAiOiJKV1QifQ.fake.access-token";
const VERSION: &str = "0123456789abcdef0123456789abcdef";

fn b64url_decode(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// The fake service: token endpoint and one RSA key `rustegon` whose "wrap" reverses bytes.
fn service(seen: &Seen) -> (u16, String) {
    let token_path = format!("/{TENANT}/oauth2/v2.0/token");
    if seen.target == token_path {
        assert_eq!(seen.method, "POST");
        assert_eq!(
            seen.header("content-type"),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(
            seen.form_field("grant_type").as_deref(),
            Some("client_credentials")
        );
        assert_eq!(
            seen.form_field("scope").as_deref(),
            Some("https://vault.azure.net/.default")
        );
        assert_eq!(seen.form_field("client_id").as_deref(), Some(CLIENT));
        if seen.form_field("client_secret").as_deref() != Some(SECRET) {
            return (
                401,
                r#"{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}"#.into(),
            );
        }
        return (
            200,
            format!(r#"{{"token_type":"Bearer","expires_in":3599,"access_token":"{TOKEN}"}}"#),
        );
    }
    assert_eq!(
        seen.header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    let Some((path, query)) = seen.target.split_once('?') else {
        return (400, "{}".into());
    };
    assert_eq!(query, "api-version=7.4");
    let body = seen.json();
    assert_eq!(body["alg"], "RSA-OAEP-256");
    let value = b64url_decode(body["value"].as_str().unwrap());
    let reversed: Vec<u8> = value.iter().rev().copied().collect();
    let kid = format!("https://unit.vault.azure.net/keys/rustegon/{VERSION}");
    let versioned = format!("/keys/rustegon/{VERSION}");
    if path == "/keys/rustegon/wrapkey"
        || path == format!("{versioned}/wrapkey")
        || path == format!("{versioned}/unwrapkey")
    {
        return (
            200,
            format!(r#"{{"kid":"{kid}","value":"{}"}}"#, b64url(&reversed)),
        );
    }
    (
        404,
        r#"{"error":{"code":"KeyNotFound","message":"A key with (name/id) missing was not found in this key vault."}}"#.into(),
    )
}

fn settings(fake: &FakeCloud, key: &str, creds: &str, wrapped: &str) -> StorageSettings {
    StorageSettings {
        encryption: "aes-256-gcm".into(),
        encryption_key_provider: "azure-kv".into(),
        encryption_key_wrapped_file: wrapped.into(),
        kms: KmsSettings {
            address: fake.url(),
            key: key.into(),
            credentials_file: creds.into(),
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

fn write(dir: &std::path::Path, name: &str, data: &[u8]) -> String {
    let path = dir.join(name);
    StdFileSystem
        .create_new_private(&path)
        .and_then(|mut f| f.append(data))
        .unwrap();
    path.to_string_lossy().into_owned()
}

#[test]
fn tc_ear_005_azure_key_vault_contract() {
    let fake = FakeCloud::start(Arc::new(service));
    let dir = tempfile::tempdir().unwrap();
    let creds = |secret: &str| {
        serde_json::json!({
            "tenant_id": TENANT,
            "client_id": CLIENT,
            "client_secret": secret,
            "authority": fake.url(),
        })
        .to_string()
    };
    let good = write(dir.path(), "azure.json", creds(SECRET).as_bytes());
    let wrapped_path = dir.path().join("w.json").to_string_lossy().into_owned();
    let s = settings(&fake, "keys/rustegon", &good, &wrapped_path);

    let kek = SecretKey::generate(&OsRng);
    let local = FileKekProvider::from_key(kek.clone());
    let client = kms::client(&s, &io()).unwrap();
    let wrapped = kms::wrap_kek(&s, client.as_ref(), &kek).unwrap();
    assert!(
        wrapped.ciphertext.starts_with(&format!("{VERSION}:")),
        "the version that wrapped is kept: {}",
        wrapped.ciphertext
    );
    write(dir.path(), "w.json", &serde_json::to_vec(&wrapped).unwrap());
    assert_eq!(kms::load_kek(&s, &io()).unwrap().key_id(), local.key_id());
    // The unwrap went to the versioned key; one token request per operation.
    let requests = fake.requests();
    assert!(
        requests.iter().any(|r| r
            .target
            .starts_with(&format!("/keys/rustegon/{VERSION}/unwrapkey"))),
        "{requests:?}"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target.ends_with("/oauth2/v2.0/token"))
            .count(),
        2
    );

    // Refusals: a wrong secret, an unknown key, a malformed key setting.
    let bad = write(dir.path(), "bad.json", creds("wrong").as_bytes());
    let err = kms::load_kek(
        &settings(&fake, "keys/rustegon", &bad, &wrapped_path),
        &io(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::KeyUnavailable);
    assert!(err.message().contains("HTTP 401: invalid_client"), "{err}");
    assert!(!err.message().contains("wrong"), "secret leaked: {err}");
    let missing = settings(&fake, "keys/missing", &good, &wrapped_path);
    let err = kms::client(&missing, &io())
        .unwrap()
        .encrypt(&[1; 32])
        .unwrap_err();
    assert!(err.message().contains("HTTP 404: KeyNotFound"), "{err}");
    for key in ["rustegon", "keys/", "keys/a/b/c", "keys/bad name"] {
        let Err(err) = kms::client(&settings(&fake, key, &good, &wrapped_path), &io()) else {
            panic!("{key:?} accepted");
        };
        assert!(err.message().contains("keys/<name>"), "{err}");
    }
    for r in fake.requests() {
        let text = format!("{:?} {:?}", r.target, r.headers);
        assert!(
            !text.contains(SECRET),
            "the secret travels in the body only"
        );
    }
}
