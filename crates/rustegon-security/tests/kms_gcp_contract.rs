// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-EAR-005 contract test of the `gcp-kms` provider (PD-762, DEC-045 (1)): the requests the
//! client sends and the answers it accepts or refuses, against a fake written from the
//! documented shapes of the Google `OAuth2` JWT-bearer token exchange and the Cloud KMS v1
//! `encrypt`/`decrypt` methods (not recorded from a real project: no account is available
//! here; a real smoke test stays open before 1.0, DEC-045 (1)). The RS256 signature itself is
//! checked against OpenSSL in `kms::gcp` unit tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use rustegon_common::ErrorCode;
use rustegon_net::http::HttpIo;
use rustegon_security::kms::{self, KmsIo};
use rustegon_sim_api::{FileSystem, OsRng, StdFileSystem};
use rustegon_storage::{
    encryption::{FileKekProvider, KekProvider, SecretKey},
    settings::{KmsSettings, StorageSettings},
};
use serde_json::Value;
use support::fake_cloud::{FakeCloud, Seen};

const KEY_PEM: &str = include_str!("fixtures/kms/test-only-rsa2048.pem");
const EMAIL: &str = "rustegon@unit-test.iam.gserviceaccount.com";
const TOKEN: &str = "ya29.fake-access-token";
const KEY: &str = "projects/unit/locations/europe-west8/keyRings/ring/cryptoKeys/rustegon";

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn unb64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

/// Header, claims and part count of a JWT.
fn jwt_parts(jwt: &str) -> (Value, Value, usize) {
    let parts: Vec<&str> = jwt.split('.').collect();
    let part = |i: usize| -> Value {
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[i])
                .unwrap(),
        )
        .unwrap()
    };
    (part(0), part(1), parts.len())
}

/// The fake: token endpoint `/token` and one key whose "encryption" reverses bytes.
fn service(base: &str, seen: &Seen) -> (u16, String) {
    if seen.target == "/token" {
        assert_eq!(
            seen.form_field("grant_type").as_deref(),
            Some("urn:ietf:params:oauth:grant-type:jwt-bearer")
        );
        let jwt = seen.form_field("assertion").unwrap();
        let (header, claims, parts) = jwt_parts(&jwt);
        assert_eq!(parts, 3);
        assert_eq!(header["alg"], "RS256");
        assert_eq!(claims["scope"], "https://www.googleapis.com/auth/cloudkms");
        assert_eq!(claims["aud"], format!("{base}/token"));
        assert_eq!(
            claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
            3600
        );
        if claims["iss"] != EMAIL {
            return (
                400,
                r#"{"error":"invalid_grant","error_description":"Invalid JWT Signature."}"#.into(),
            );
        }
        return (
            200,
            format!(r#"{{"access_token":"{TOKEN}","expires_in":3599,"token_type":"Bearer"}}"#),
        );
    }
    assert_eq!(
        seen.header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    let body = seen.json();
    let reverse = |s: &str| {
        let mut v = unb64(s);
        v.reverse();
        b64(&v)
    };
    if seen.target == format!("/v1/{KEY}:encrypt") {
        let c = reverse(body["plaintext"].as_str().unwrap());
        return (
            200,
            format!(r#"{{"name":"{KEY}/cryptoKeyVersions/1","ciphertext":"{c}"}}"#),
        );
    }
    if seen.target == format!("/v1/{KEY}:decrypt") {
        let p = reverse(body["ciphertext"].as_str().unwrap());
        return (200, format!(r#"{{"plaintext":"{p}"}}"#));
    }
    (
        403,
        r#"{"error":{"code":403,"message":"Permission 'cloudkms.cryptoKeyVersions.useToEncrypt' denied","status":"PERMISSION_DENIED"}}"#.into(),
    )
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
fn tc_ear_005_gcp_cloud_kms_contract() {
    let base = Arc::new(OnceLock::<String>::new());
    let url = Arc::clone(&base);
    let fake = FakeCloud::start(Arc::new(move |seen: &Seen| {
        service(url.get().unwrap(), seen)
    }));
    base.set(fake.url()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let account = |email: &str| {
        serde_json::json!({
            "type": "service_account",
            "project_id": "unit",
            "private_key_id": "0",
            "private_key": KEY_PEM,
            "client_email": email,
            "client_id": "1",
            "token_uri": format!("{}/token", fake.url()),
        })
        .to_string()
    };
    let good = write(dir.path(), "sa.json", account(EMAIL).as_bytes());
    let settings = |key: &str, creds: &str| StorageSettings {
        encryption: "aes-256-gcm".into(),
        encryption_key_provider: "gcp-kms".into(),
        encryption_key_wrapped_file: dir.path().join("w.json").to_string_lossy().into_owned(),
        kms: KmsSettings {
            address: fake.url(),
            key: key.into(),
            credentials_file: creds.into(),
            timeout_ms: 5_000,
            ..KmsSettings::default()
        },
        ..StorageSettings::default()
    };
    let s = settings(KEY, &good);

    let kek = SecretKey::generate(&OsRng);
    let local = FileKekProvider::from_key(kek.clone());
    let client = kms::client(&s, &io()).unwrap();
    let wrapped = kms::wrap_kek(&s, client.as_ref(), &kek).unwrap();
    write(dir.path(), "w.json", &serde_json::to_vec(&wrapped).unwrap());
    assert_eq!(kms::load_kek(&s, &io()).unwrap().key_id(), local.key_id());
    let tokens = fake
        .requests()
        .iter()
        .filter(|r| r.target == "/token")
        .count();
    assert_eq!(tokens, 2, "one token per operation");

    // Refusals: another account (the token is refused), a key without permission, bad keys.
    let other = write(
        dir.path(),
        "other.json",
        account("other@unit-test.iam.gserviceaccount.com").as_bytes(),
    );
    let err = kms::load_kek(&settings(KEY, &other), &io()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::KeyUnavailable);
    assert!(err.message().contains("HTTP 400: invalid_grant"), "{err}");
    let denied = KEY.replace("rustegon", "other");
    let err = kms::client(&settings(&denied, &good), &io())
        .unwrap()
        .encrypt(&[1; 32])
        .unwrap_err();
    assert!(
        err.message().contains("HTTP 403: PERMISSION_DENIED"),
        "{err}"
    );
    for key in [
        "rustegon",
        "projects/p/cryptoKeys/k",
        "projects/p q/locations/l/keyRings/r/cryptoKeys/k",
    ] {
        assert!(kms::client(&settings(key, &good), &io()).is_err(), "{key}");
    }
    // A key file without a usable private key is refused without quoting it.
    let broken_json = serde_json::json!({
        "client_email": EMAIL,
        "private_key": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        "token_uri": "https://oauth2.googleapis.com/token",
    })
    .to_string();
    let broken = write(dir.path(), "broken.json", broken_json.as_bytes());
    let Err(err) = kms::client(&settings(KEY, &broken), &io()) else {
        panic!("a broken key was accepted");
    };
    assert!(err.message().contains("private_key"), "{err}");
    assert!(!err.message().contains("AAAA"), "{err}");
}
