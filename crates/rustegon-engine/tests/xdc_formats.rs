// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Persisted format of XDC stream records (implementation-rules.md §6; ADR-049 point 10;
//! `embedded/xdc.rs`): record v1 (`RDoc`) under `0x02 'x' ‖ name`.
//!
//! Generate the missing fixture: `RUSTEGON_WRITE_FIXTURES=1 cargo nextest run -p
//! rustegon-engine --test xdc_formats`.

#![allow(clippy::unwrap_used)]

use rustegon_common::Redacted;
use rustegon_doc::{Value, rdoc};
use rustegon_engine::embedded::{StreamRecord, StreamState, stream_key};
use rustegon_mvcc::Timestamp;

const RECORD: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/formats/xdc_stream/1/record.bin"
);

fn sample() -> StreamRecord {
    StreamRecord {
        name: "orders-to-dr".into(),
        id: "0123456789abcdef0123456789abcdef".into(),
        source_addresses: vec!["10.0.0.1:7443".into(), "10.0.0.2:7443".into()],
        source_server_name: "rustegon.source.example".into(),
        source_ca_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
        source_api_key: Redacted::new("rgn_k1_s3cr3t".into()),
        source_database: "orders".into(),
        target_database: "orders-dr".into(),
        state: StreamState::Bootstrapping,
        frontier: Some(Timestamp::new(1_000_000_000, 3)),
        bootstrap: Some((Timestamp::new(2_000_000_000, 0), vec![0x03, 0x00, 0xff])),
        error: Some("stopped".into()),
    }
}

/// ADR-049 point 10: record v1 matches its fixture and round trips; the key is the prefix
/// and the name; the API key never shows in the record's `Debug`.
#[test]
fn adr_049_stream_record_v1_matches_its_fixture() {
    assert_eq!(stream_key("s"), vec![0x02, b'x', b's']);
    let bytes = sample().encode().unwrap();
    if std::env::var_os("RUSTEGON_WRITE_FIXTURES").is_some()
        && !std::path::Path::new(RECORD).exists()
    {
        std::fs::write(RECORD, &bytes).unwrap();
    }
    assert_eq!(bytes, std::fs::read(RECORD).unwrap());
    assert_eq!(StreamRecord::decode(&bytes).unwrap(), sample());
    assert!(!format!("{:?}", sample()).contains("s3cr3t"));
    let minimal = StreamRecord {
        frontier: None,
        bootstrap: None,
        error: None,
        state: StreamState::Running,
        ..sample()
    };
    assert_eq!(
        StreamRecord::decode(&minimal.encode().unwrap()).unwrap(),
        minimal
    );
}

/// ADR-049 point 10: every damage is refused, never a panic.
#[test]
fn adr_049_stream_record_refuses_damage() {
    let bytes = std::fs::read(RECORD).unwrap();
    for cut in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(StreamRecord::decode(&bytes[..cut]).is_err(), "cut {cut}");
    }
    let doc = rdoc::decode(&bytes).unwrap();
    let with = |name: &str, value: Option<Value>| {
        let mut d = doc.clone();
        match value {
            Some(v) => {
                d.insert(name, v);
            }
            None => {
                d.remove(name);
            }
        }
        rdoc::encode(&d).unwrap()
    };
    for (name, value) in [
        ("xdc_format", Some(Value::Int64(2))),
        ("type", Some(Value::String("protected_timestamp".into()))),
        ("state", Some(Value::String("paused".into()))),
        ("frontier_wall", Some(Value::Int64(-1))),
        ("frontier_logical", None),
        ("bootstrap_resume", Some(Value::String("zz".into()))),
        ("bootstrap_wall", None),
        (
            "source_addresses",
            Some(Value::Array(vec![Value::Int64(1)])),
        ),
        ("name", None),
        ("extra", Some(Value::Null)),
    ] {
        assert!(
            StreamRecord::decode(&with(name, value.clone())).is_err(),
            "{name} = {value:?}"
        );
    }
}
