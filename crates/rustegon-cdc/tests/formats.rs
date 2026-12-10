// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Persisted CDC formats (implementation-rules.md §6): resume token format 1 and subscription
//! record format 1 must keep their exact bytes and stay readable (FR-CDC-003, FR-CDC-005).

#![allow(clippy::unwrap_used, clippy::panic)]

use std::{path::PathBuf, time::Duration};

use rustegon_cdc::{
    Position, Scope,
    subscription::{Mode, SubscriptionRecord, SubscriptionSpec, decode_record, encode_record},
};
use rustegon_mvcc::Timestamp;

fn fixture(path: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/formats")
        .join(path);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

const TS: Timestamp = Timestamp::new(1_767_225_600_000_000_000, 3);

fn sample_record() -> SubscriptionRecord {
    SubscriptionRecord {
        spec: SubscriptionSpec {
            name: "orders_paid".into(),
            scope: Scope::Collection("shop".into(), "orders".into()),
            filter: Some("op = 'update' AND fullDocument.status = 'paid'".into()),
            full_document: true,
            before: false,
            mode: Mode::Concurrent { partitions: 2 },
            ack_timeout: Duration::from_secs(60),
            batch_max: 4096,
        },
        frontiers: vec![Position::resolved(TS), Position::event(TS, b"k1".to_vec())],
        created_at_ms: 1_767_225_600_000,
    }
}

#[test]
fn fr_cdc_005_subscription_record_v1_fixture_is_stable_and_readable() {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/formats/subscription/1");
    let path = dir.join("record.bin");
    let bytes = encode_record(&sample_record()).unwrap();
    if !path.exists() && std::env::var_os("RUSTEGON_WRITE_FIXTURES").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, &bytes).unwrap();
    }
    let stored = fixture("subscription/1/record.bin");
    assert_eq!(stored, bytes, "subscription record: encoder output changed");
    assert_eq!(decode_record(&stored).unwrap(), sample_record());
    // Strict decoding: a frontier count that does not match the partitions is corruption.
    let mut wrong = sample_record();
    wrong.frontiers.pop();
    let err = decode_record(&encode_record(&wrong).unwrap()).unwrap_err();
    assert_eq!(err.code(), rustegon_common::ErrorCode::StorageCorruption);
}

#[test]
fn fr_cdc_003_resume_token_v1_fixtures_are_stable_and_readable() {
    let resolved = Position::resolved(TS);
    let event = Position::event(TS, b"k1".to_vec());
    for (pos, file) in [
        (resolved, "resume_token/1/resolved.bin"),
        (event, "resume_token/1/event.bin"),
    ] {
        let bytes = fixture(file);
        assert_eq!(pos.encode(), bytes, "{file}: encoding changed");
        assert_eq!(Position::decode(&bytes).unwrap(), pos, "{file}");
    }
}
