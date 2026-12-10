// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Persisted format of the bulk import job record, format 1 (FR-BLK-002, bulk-import.md §5;
//! implementation-rules.md §6): the encoder reproduces the committed fixture byte for byte, the
//! decoder reads it back, and the decoder is strict.
//!
//! Write the missing fixture (an existing one is never overwritten):
//! `RUSTEGON_WRITE_FIXTURES=1 cargo nextest run -p rustegon-engine --test import_formats`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use rustegon_doc::{Value, rdoc};
use rustegon_engine::embedded::{
    ImportJobRecord, ImportMode, decode_import_job, encode_import_job, import_job_key,
};

fn sample() -> ImportJobRecord {
    ImportJobRecord {
        job_id: 0x0123_4567_89AB_CDEF,
        database_id: 100,
        collection_id: 0x0102_0304,
        database: "shop".into(),
        name: "orders".into(),
        mode: ImportMode::ReplaceEmpty,
        started_at_ms: 1_764_460_800_000,
        node: "local".into(),
    }
}

#[test]
fn tc_blk_002_import_job_v1_fixture_is_stable_and_readable() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/formats/import_job/1");
    let path = dir.join("record.bin");
    let bytes = encode_import_job(&sample()).unwrap();
    if !path.exists() && std::env::var_os("RUSTEGON_WRITE_FIXTURES").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, &bytes).unwrap();
    }
    let fixture =
        std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {} missing ({e})", path.display()));
    assert_eq!(fixture, bytes, "import job record: encoder output changed");
    assert_eq!(decode_import_job(&fixture).unwrap(), sample());
    // Key: 0x02 'j' collection_id(u32 BE).
    assert_eq!(import_job_key(0x0102_0304), [0x02, b'j', 1, 2, 3, 4]);
}

#[test]
fn tc_blk_002_import_job_decoder_is_strict() {
    let mut create = sample();
    create.mode = ImportMode::Create;
    let bytes = encode_import_job(&create).unwrap();
    assert_eq!(decode_import_job(&bytes).unwrap(), create);
    // An unknown field means format 2.
    let mut doc = rdoc::decode(&bytes).unwrap();
    doc.insert("heartbeat", Value::Int64(1));
    assert!(decode_import_job(&rdoc::encode(&doc).unwrap()).is_err());
    // An unsupported version, a wrong type or mode.
    for (field, value) in [
        ("import_job_format", Value::Int64(2)),
        ("type", Value::String("index_build".into())),
        ("mode", Value::String("append".into())),
        ("job_id", Value::String("xyz".into())),
    ] {
        let mut doc = rdoc::decode(&bytes).unwrap();
        doc.insert(field, value);
        assert!(
            decode_import_job(&rdoc::encode(&doc).unwrap()).is_err(),
            "{field}"
        );
    }
    for cut in 0..bytes.len() {
        assert!(decode_import_job(&bytes[..cut]).is_err(), "cut {cut}");
    }
}
