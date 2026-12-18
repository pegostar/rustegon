// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-EAR-005 / AC-EAR-002 for the `aws-kms` provider (PD-762, DEC-045 (1)): wrap and unwrap the
//! local KEK through an AWS KMS emulator (`local-kms`, the `TrentService` JSON 1.1 API), and the
//! `RGN-4006` refusals. The emulator does not check signatures; the `SigV4` signing itself is
//! covered by the AWS test suite vectors in `rustegon-net::http::sigv4`. A real AWS smoke test
//! stays open for the owner's account before 1.0 (DEC-045 (1)).
//!
//! Needs `RUSTEGON_TEST_AWS_KMS_ENDPOINT` (`http://127.0.0.1:<port>`); skipped otherwise.
//!
//! ```text
//! docker run -d --rm -p 127.0.0.1:8080:8080 \
//!   nsmithuk/local-kms@sha256:360d7377b6f3687c89a622236791e4fa3f7316366267b437829edbdfa8a5fc60
//! RUSTEGON_TEST_AWS_KMS_ENDPOINT=http://127.0.0.1:8080 \
//!   cargo nextest run -p rustegon-security -E 'test(/aws_kms/)'
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]
// Set-up talks to the external emulator over a real socket, outside the code under test.
#![allow(clippy::disallowed_methods)]

use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    path::Path,
    sync::Arc,
};

use rustegon_common::ErrorCode;
use rustegon_net::http::HttpIo;
use rustegon_security::kms::{self, KmsIo};
use rustegon_sim_api::{FileSystem, OsRng, StdFileSystem};
use rustegon_storage::{
    encryption::{FileKekProvider, KekProvider, SecretKey},
    settings::{KmsSettings, StorageSettings},
};

/// The emulator's default region.
const REGION: &str = "eu-west-2";
const SECRET: &str = "test-secret-key-never-printed";

/// `TrentService.CreateKey` on the emulator (set-up only); the new key id.
fn create_key(endpoint: &str) -> String {
    let host = endpoint.trim_start_matches("http://").trim_end_matches('/');
    let mut s = TcpStream::connect(host).unwrap();
    let body = "{}";
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: {host}\r\nX-Amz-Target: TrentService.CreateKey\r\n\
         Content-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    let json = answer.split("\r\n\r\n").nth(1).unwrap();
    let v: serde_json::Value = serde_json::from_str(json).unwrap();
    v["KeyMetadata"]["KeyId"].as_str().unwrap().to_owned()
}

fn write(dir: &Path, name: &str, data: &[u8]) -> String {
    let path = dir.join(name);
    StdFileSystem
        .create_new_private(&path)
        .and_then(|mut f| f.append(data))
        .unwrap();
    path.to_string_lossy().into_owned()
}

fn io() -> KmsIo {
    KmsIo {
        fs: Arc::new(StdFileSystem),
        http: HttpIo::production(),
    }
}

#[test]
fn tc_ear_005_aws_kms_emulator_wraps_and_unwraps_the_local_kek() {
    let Ok(endpoint) = std::env::var("RUSTEGON_TEST_AWS_KMS_ENDPOINT") else {
        eprintln!("skipped: RUSTEGON_TEST_AWS_KMS_ENDPOINT not set");
        return;
    };
    let key_id = create_key(&endpoint);
    let dir = tempfile::tempdir().unwrap();
    let creds = write(
        dir.path(),
        "aws.json",
        format!(r#"{{"access_key_id": "AKIDTEST", "secret_access_key": "{SECRET}"}}"#).as_bytes(),
    );
    let s = StorageSettings {
        encryption: "aes-256-gcm".into(),
        encryption_key_provider: "aws-kms".into(),
        encryption_key_wrapped_file: dir.path().join("w.json").to_string_lossy().into_owned(),
        kms: KmsSettings {
            address: endpoint.clone(),
            key: key_id.clone(),
            region: REGION.into(),
            credentials_file: creds.clone(),
            timeout_ms: 5_000,
            ..KmsSettings::default()
        },
        ..StorageSettings::default()
    };

    let kek = SecretKey::generate(&OsRng);
    let local = FileKekProvider::from_key(kek.clone());
    let client = kms::client(&s, &io()).unwrap();
    let wrapped = kms::wrap_kek(&s, client.as_ref(), &kek).unwrap();
    assert_eq!(wrapped.provider, "aws-kms");
    write(
        dir.path(),
        "w.json",
        &serde_json::to_vec_pretty(&wrapped).unwrap(),
    );
    let provider = kms::load_kek(&s, &io()).unwrap();
    assert_eq!(provider.key_id(), local.key_id());

    // An unknown key: RGN-4006 with the service's error name.
    let mut other = s.clone();
    other.kms.key = "00000000-0000-0000-0000-000000000000".into();
    let err = kms::client(&other, &io())
        .unwrap()
        .encrypt(&[1; 32])
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::KeyUnavailable, "{err}");
    assert!(err.message().contains("HTTP 400"), "{err}");
    assert!(err.message().contains("NotFoundException"), "{err}");

    // A broken credentials file is reported without its contents.
    let mut broken = s.clone();
    broken.kms.credentials_file = write(
        dir.path(),
        "broken.json",
        format!(r#"{{"access_key_id": "AKIDTEST", "secret_access_key": "{SECRET}""#).as_bytes(),
    );
    let Err(err) = kms::client(&broken, &io()) else {
        panic!("a broken credentials file was accepted");
    };
    assert_eq!(err.code(), ErrorCode::KeyUnavailable);
    assert!(!err.message().contains(SECRET), "secret leaked: {err}");

    // No region, then an unreachable endpoint.
    let mut no_region = s.clone();
    no_region.kms.region = String::new();
    assert!(kms::client(&no_region, &io()).is_err());
    let mut down = s;
    down.kms.address = "http://127.0.0.1:9".into();
    down.kms.timeout_ms = 500;
    let err = kms::load_kek(&down, &io()).unwrap_err();
    assert!(err.message().contains("unreachable"), "{err}");
    assert!(!err.message().contains(SECRET), "secret leaked: {err}");
}
