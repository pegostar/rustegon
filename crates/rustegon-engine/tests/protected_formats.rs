// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Persisted format of protected timestamp records (implementation-rules.md §6; ADR-048
//! point 3; `embedded/protect.rs`): record v1 (`RDoc`) under `0x02 'h' ‖ id (16 bytes)`.

#![allow(clippy::unwrap_used)]

use rustegon_doc::{Document, Value, rdoc};
use rustegon_engine::embedded::{
    ProtectionRecord, decode_protection, encode_protection, protection_key,
};
use rustegon_mvcc::Timestamp;

const RECORD: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/formats/protected_ts/1/record.bin"
);

fn sample() -> ProtectionRecord {
    ProtectionRecord {
        id: [7; 16],
        ts: Timestamp::new(1_000_000_000, 3),
        created_at_ms: 1_000,
        expires_at_ms: 3_601_000,
        owner_kind: "backup_job".into(),
        owner_id: "job-1".into(),
    }
}

#[test]
fn adr_048_protected_timestamp_record_v1_matches_its_fixture() {
    let key = protection_key(&[7; 16]);
    assert_eq!(&key[..2], &[0x02, b'h']);
    assert_eq!(key.len(), 18);
    let bytes = std::fs::read(RECORD).unwrap();
    assert_eq!(encode_protection(&sample()).unwrap(), bytes);
    assert_eq!(decode_protection(&key, &bytes).unwrap(), sample());
}

#[test]
fn adr_048_protected_timestamp_record_refuses_damage() {
    let key = protection_key(&[7; 16]);
    let bytes = std::fs::read(RECORD).unwrap();
    assert!(decode_protection(&key[..17], &bytes).is_err(), "short key");
    assert!(
        decode_protection(&[0x02, b'p', 0], &bytes).is_err(),
        "other prefix"
    );
    for cut in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(decode_protection(&key, &bytes[..cut]).is_err(), "cut {cut}");
    }
    let doc = rdoc::decode(&bytes).unwrap();
    let with = |name: &str, value: Value| {
        let mut d: Document = doc.clone();
        d.insert(name, value);
        rdoc::encode(&d).unwrap()
    };
    for (name, value) in [
        ("pts_format", Value::Int64(2)),
        ("type", Value::String("subscription".into())),
        ("ts_wall", Value::Int64(-1)),
        ("ts_logical", Value::String("3".into())),
        ("extra", Value::Int64(1)),
    ] {
        assert!(
            decode_protection(&key, &with(name, value)).is_err(),
            "{name}"
        );
    }
}
