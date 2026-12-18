// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-BKP-007 (Azure Blob, against Azurite) and TC-BKP-008 (Google Cloud Storage, against
//! fake-gcs-server): FR-BKP-004, AC-BKP-004, PD-764.
//!
//! Each needs a running emulator, named by the environment; without it the test is skipped
//! with a message. `scripts/ci-local.sh` (docker mode) starts both, pinned by digest:
//! - `RUSTEGON_TEST_AZURE_ENDPOINT` (`http://127.0.0.1:<port>/devstoreaccount1`), with
//!   Azurite's well-known development account `devstoreaccount1` and its published key;
//! - `RUSTEGON_TEST_GCS_ENDPOINT` (`http://127.0.0.1:<port>`), fake-gcs-server with
//!   `-scheme http` (no authentication).
//!
//! Per store: the backup format round trip through a URL with a multi-part object, a listing
//! beyond one page, refused credentials (`RGN-3002`, not retryable, no secret in the message),
//! and a node backup restored from the store equal to the source.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

mod support;

use std::{path::Path, sync::Arc};

use rustegon_backup::{
    AzureDestination, AzureLocation, BackupId, BackupSettings, Destination, DestinationUrl,
    GcsDestination, GcsLocation, ObjectStoreSettings, PhysicalBackups, PhysicalConfig, RestoreKind,
    RestoreRequest, S3Io, SourceInfo, open_destination, restore_data_dir,
};
use rustegon_catalog::DatabaseOptions;
use rustegon_doc::{Document, Value};
use rustegon_engine::embedded::{CancelCheck, EmbeddedDb};
use rustegon_sim::{SimFileSystem, workload::rng::SimRng};
use rustegon_sim_api::{Clock, FileSystem, OpenMode, OsRng, Rng, StdFileSystem, SystemClock};
use rustegon_storage::EngineOptions;

/// Azurite's development account and key, published in its documentation (not a secret).
const AZURITE_ACCOUNT: &str = "devstoreaccount1";
const AZURITE_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

fn run_name(tag: &str) -> String {
    format!("{tag}-{:016x}", OsRng.next_u64())
}

/// Writes `json` to a temporary credentials file and returns it with its directory.
fn credentials(json: &serde_json::Value) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credentials.json");
    let mut f = StdFileSystem.open(&path, OpenMode::Truncate).unwrap();
    f.append(json.to_string().as_bytes()).unwrap();
    f.sync_data().unwrap();
    (dir, path)
}

fn small_parts(credentials_file: Option<std::path::PathBuf>) -> ObjectStoreSettings {
    ObjectStoreSettings {
        credentials_file,
        part_size_mib: 1,
        max_attempts: 2,
        ..ObjectStoreSettings::default()
    }
}

fn doc(id: i64) -> Document {
    Document::try_from_fields(vec![
        ("_id".to_owned(), Value::Int64(id)),
        ("v".to_owned(), Value::String(format!("object-store-{id}"))),
    ])
    .unwrap()
}

/// A node backup of a small store on `dest`, restored from it: every document is back.
fn node_backup_round_trip(dest: &dyn Destination) {
    let fs = Arc::new(SimFileSystem::new());
    let sim = || Arc::clone(&fs) as Arc<dyn FileSystem>;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let db = Arc::new(
        EmbeddedDb::open_with_kek(
            sim(),
            Path::new("/node/store"),
            Arc::clone(&clock),
            Arc::new(SimRng::new(1)),
            EngineOptions {
                memtable_size: 32 << 10,
                ..EngineOptions::default()
            },
            None,
        )
        .unwrap(),
    );
    db.create_database("shop", &DatabaseOptions::default())
        .unwrap();
    for id in 0..200 {
        db.insert("shop", "items", &doc(id)).unwrap();
    }
    let physical = PhysicalBackups::open(
        Arc::clone(&db),
        sim(),
        Arc::clone(&clock),
        Arc::new(SimRng::new(2)),
        PhysicalConfig::new(
            "/node".into(),
            SourceInfo {
                cluster_id: "single-node".into(),
                node_id: "node1".into(),
                server_version: "test".into(),
            },
        ),
    )
    .unwrap();
    let never: CancelCheck = Arc::new(|| false);
    let created = physical.create_backup(dest, &never).unwrap();
    drop(physical);
    drop(db);
    let id = BackupId::parse(&created.manifest.backup_id).unwrap();
    restore_data_dir(
        &sim(),
        &clock,
        &(Arc::new(SimRng::new(3)) as Arc<dyn Rng>),
        &RestoreRequest {
            source: dest,
            id: &id,
            data_dir: Path::new("/restored"),
            kind: RestoreKind::Backup,
            kek: None,
        },
    )
    .unwrap();
    let restored = EmbeddedDb::open_with_kek(
        sim(),
        Path::new("/restored/store"),
        clock,
        Arc::new(SimRng::new(4)),
        EngineOptions::default(),
        None,
    )
    .unwrap();
    for id in 0..200 {
        let got = restored
            .get("shop", "items", &Value::Int64(id))
            .unwrap()
            .unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(got.get("v"), doc(id).get("v"), "{id}");
    }
}

/// Puts one more key than a listing page holds, lists them back, deletes them.
fn paginates(dest: &dyn Destination, page: usize) {
    let keys: Vec<String> = (0..=page).map(|i| format!("many/k{i:05}")).collect();
    for key in &keys {
        dest.put_bytes(key, key.as_bytes()).unwrap();
    }
    assert_eq!(dest.list("many").unwrap(), keys);
    assert_eq!(dest.list_children("").unwrap(), ["many"]);
    for key in &keys {
        dest.delete(key).unwrap();
    }
    assert_eq!(dest.list("").unwrap(), Vec::<String>::new());
}

fn assert_refused(err: rustegon_backup::BackupError, secret: &str) {
    assert!(!err.to_string().contains(secret), "{err}");
    let common = rustegon_common::Error::from(err);
    assert_eq!(common.code().code(), 3002, "{common}");
    assert!(!common.retryable(), "{common}");
}

// ---------------------------------------------------------------------------------------------
// TC-BKP-007: Azure Blob on Azurite
// ---------------------------------------------------------------------------------------------

fn azurite() -> Option<String> {
    let endpoint = std::env::var("RUSTEGON_TEST_AZURE_ENDPOINT").ok();
    if endpoint.is_none() {
        eprintln!(
            "SKIPPED: TC-BKP-007 needs Azurite; set RUSTEGON_TEST_AZURE_ENDPOINT \
             (scripts/ci-local.sh starts it in docker mode)"
        );
    }
    endpoint
}

fn azure(endpoint: &str, container: &str, settings: &ObjectStoreSettings) -> AzureDestination {
    AzureDestination::open(
        &AzureLocation {
            account: AZURITE_ACCOUNT.into(),
            container: container.into(),
            prefix: "rustegon/tc-bkp-007".into(),
            endpoint: Some(endpoint.into()),
        },
        settings,
        &S3Io::production(Arc::new(StdFileSystem)),
        &|_| None,
    )
    .unwrap()
}

#[test]
fn tc_bkp_007_azurite_backup_round_trip_listing_and_refusal() {
    let Some(endpoint) = azurite() else { return };
    let (_dir, key_file) = credentials(&serde_json::json!({ "account_key": AZURITE_KEY }));
    let settings = small_parts(Some(key_file));
    let container = run_name("c");
    azure(&endpoint, &container, &settings)
        .create_container()
        .unwrap();

    // Through the URL, as the server and the CLI open it: 3 MiB + 5 bytes in 1 MiB blocks.
    let url = DestinationUrl::parse(&format!(
        "azure://{AZURITE_ACCOUNT}/{container}/rustegon/tc-bkp-007?endpoint={endpoint}"
    ))
    .unwrap();
    let stores = BackupSettings {
        azure: settings.clone(),
        ..BackupSettings::default()
    };
    let dest = open_destination(&url, Arc::new(StdFileSystem), &stores).unwrap();
    support::round_trip(dest.as_ref(), 3 * (1 << 20) + 5, 1);
    node_backup_round_trip(dest.as_ref());

    // One more than the 5000-blob page of List Blobs.
    let other = run_name("l");
    let listing = azure(&endpoint, &other, &settings);
    listing.create_container().unwrap();
    paginates(&listing, 5000);

    // A wrong key: Azurite checks the Shared Key signature.
    let wrong = "d3Jvbmcta2V5LXdyb25nLWtleS13cm9uZy1rZXktd3Jvbmc=";
    let (_dir2, bad_file) = credentials(&serde_json::json!({ "account_key": wrong }));
    let err = azure(&endpoint, &container, &small_parts(Some(bad_file)))
        .list("")
        .unwrap_err();
    assert_refused(err, wrong);
}

// ---------------------------------------------------------------------------------------------
// TC-BKP-008: Google Cloud Storage on fake-gcs-server
// ---------------------------------------------------------------------------------------------

fn fake_gcs() -> Option<String> {
    let endpoint = std::env::var("RUSTEGON_TEST_GCS_ENDPOINT").ok();
    if endpoint.is_none() {
        eprintln!(
            "SKIPPED: TC-BKP-008 needs fake-gcs-server; set RUSTEGON_TEST_GCS_ENDPOINT \
             (scripts/ci-local.sh starts it in docker mode)"
        );
    }
    endpoint
}

fn gcs(endpoint: &str, bucket: &str, settings: &ObjectStoreSettings) -> GcsDestination {
    GcsDestination::open(
        &GcsLocation {
            bucket: bucket.into(),
            prefix: "rustegon/tc-bkp-008".into(),
            endpoint: Some(endpoint.into()),
        },
        settings,
        &S3Io::production(Arc::new(StdFileSystem)),
        &|_| None,
    )
    .unwrap()
}

#[test]
fn tc_bkp_008_fake_gcs_backup_round_trip_listing_and_refusal() {
    let Some(endpoint) = fake_gcs() else { return };
    let settings = small_parts(None);
    let bucket = run_name("b");
    gcs(&endpoint, &bucket, &settings)
        .create_bucket("rustegon-test")
        .unwrap();

    // Through the URL: 3 MiB + 5 bytes, a resumable upload of four 1 MiB chunks.
    let url = DestinationUrl::parse(&format!(
        "gs://{bucket}/rustegon/tc-bkp-008?endpoint={endpoint}"
    ))
    .unwrap();
    let stores = BackupSettings {
        gcs: settings.clone(),
        ..BackupSettings::default()
    };
    let dest = open_destination(&url, Arc::new(StdFileSystem), &stores).unwrap();
    support::round_trip(dest.as_ref(), 3 * (1 << 20) + 5, 1);
    node_backup_round_trip(dest.as_ref());

    // One more than the 1000-object page of objects.list.
    let listing = gcs(&endpoint, &run_name("l"), &settings);
    listing.create_bucket("rustegon-test").unwrap();
    paginates(&listing, 1000);

    // The emulator does not authenticate: a key whose token endpoint refuses (the emulator
    // has no /token) stands for refused credentials.
    let pem = include_str!("../../rustegon-security/tests/fixtures/kms/test-only-rsa2048.pem");
    let (_dir, key_file) = credentials(&serde_json::json!({
        "type": "service_account",
        "client_email": "sa@rustegon-test.iam.gserviceaccount.com",
        "private_key": pem,
        "token_uri": format!("{endpoint}/token"),
    }));
    let err = gcs(&endpoint, &bucket, &small_parts(Some(key_file)))
        .list("")
        .unwrap_err();
    assert_refused(err, "PRIVATE KEY");
}
