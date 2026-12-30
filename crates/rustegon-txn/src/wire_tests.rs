// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Frame fixtures v1 of `wire.rs` (implementation-rules.md §6; PD-551): the current encoder
//! reproduces every committed fixture byte for byte (a failure means the format changed: new
//! version, new fixtures, never a regeneration), the decoder reads each back, and damaged
//! frames are refused without a panic. Write missing fixtures (existing ones are never
//! overwritten): `RUSTEGON_WRITE_FIXTURES=1 cargo nextest run -p rustegon-txn pd_551`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::path::PathBuf;

use super::*;

const ID: TxnId = *b"0123456789abcdef";

fn ts(n: u64) -> Timestamp {
    Timestamp::new(1_765_000_000_000_000_000 + n, u32::try_from(n % 7).unwrap())
}

fn meta() -> TxnMeta {
    TxnMeta {
        txn_id: ID,
        epoch: 2,
        write_ts: ts(5),
        seq: 9,
        anchor_key: b"\x03\x00anchor".to_vec(),
        ignored_seq_ranges: vec![SeqRange { start: 3, end: 4 }],
    }
}

fn record(status: TxnStatus) -> TxnRecord {
    TxnRecord {
        status,
        write_ts: ts(8),
        read_ts: ts(1),
        priority: 77,
        heartbeat_ts: ts(9),
        in_flight_writes: Vec::new(),
        lock_spans: Vec::new(),
        epoch: 0,
        ignored_seq_ranges: Vec::new(),
    }
}

fn reads() -> ReadSet {
    let mut set = ReadSet::default();
    set.add_point(b"\x03\x00p", usize::MAX);
    set.add_span(b"\x03\x00a", b"\x03\x00m", usize::MAX);
    set
}

fn read_request() -> ReadRequest {
    ReadRequest {
        start: b"\x03\x00k".to_vec(),
        end: b"\x03\x00z".to_vec(),
        read_ts: ts(2),
        uncertainty: Uncertainty::new(ts(2), Duration::from_millis(250)),
        ctx: TxnContext {
            txn_id: ID,
            epoch: 1,
            seq: 4,
            ignored_seq_ranges: vec![SeqRange { start: 2, end: 2 }],
        },
        reader: ID,
        local: false,
        max_keys: 100,
    }
}

fn anchor() -> Vec<u8> {
    b"\x03\x00anchor".to_vec()
}

fn key() -> Vec<u8> {
    b"\x03\x00k".to_vec()
}

fn requests() -> Vec<(&'static str, RangeRequest)> {
    let resolution = IntentResolution::Commit {
        txn_id: ID,
        epoch: 2,
        commit_ts: ts(8),
        ignored_seq_ranges: vec![SeqRange { start: 3, end: 4 }],
    };
    vec![
        ("get", RangeRequest::Get(read_request())),
        ("scan", RangeRequest::Scan(read_request())),
        // Range fragments (PD-750; added before frame v1 was released).
        (
            "fragment",
            RangeRequest::Fragment {
                read: read_request(),
                stages: b"stages".to_vec(),
            },
        ),
        // Cluster snapshot reads (PD-303, ADR-048; added before frame v1 was released).
        (
            "export_at",
            RangeRequest::ExportAt {
                start: key(),
                end: b"\x03z".to_vec(),
                ts: ts(5),
                max_keys: 1000,
            },
        ),
        // Write concern `all` (PD-769; tag 28, additive to frame v1).
        ("await_voters", RangeRequest::AwaitVoters { limit_ms: 5000 }),
        ("list_txns", RangeRequest::ListTxns),
        (
            "kill_txn",
            RangeRequest::KillTxn {
                txn_id: ID,
                only: Some("alice".into()),
            },
        ),
        ("index_use", RangeRequest::IndexUse(vec![7, 9])),
        ("list_queries", RangeRequest::ListQueries),
        ("kill_query", RangeRequest::KillQuery(7)),
        // Incremental exports of cluster backups (PD-757; added before frame v1 was released).
        (
            "export_changes",
            RangeRequest::ExportChanges {
                start: key(),
                end: b"\x03z".to_vec(),
                from: ts(3),
                to: ts(5),
                max_keys: 1000,
            },
        ),
        (
            "write",
            RangeRequest::Write(WriteRequest {
                key: key(),
                value: VersionValue::Value(Bytes::from_static(b"v")),
                meta: meta(),
                snapshot_read_ts: Some(ts(1)),
                record: Some(record(TxnStatus::Pending)),
                strict: Some(ts(2)),
            }),
        ),
        (
            "fast_write",
            RangeRequest::FastWrite {
                key: key(),
                value: VersionValue::Tombstone,
            },
        ),
        (
            "commit",
            RangeRequest::Commit(CommitRequest {
                anchor: anchor(),
                txn_id: ID,
                epoch: 2,
                read_ts: ts(1),
                commit_ts: ts(8),
                ignored: vec![SeqRange { start: 3, end: 4 }],
                keys: vec![anchor(), key()],
                refresh: Some(reads()),
            }),
        ),
        // Commands of several writes (ADR-056), added to frame v1.
        (
            "write_batch",
            RangeRequest::WriteBatch(vec![
                WriteRequest {
                    key: anchor(),
                    value: VersionValue::Value(Bytes::from_static(b"v")),
                    meta: meta(),
                    snapshot_read_ts: None,
                    record: Some(record(TxnStatus::Pending)),
                    strict: None,
                },
                WriteRequest {
                    key: key(),
                    value: VersionValue::Tombstone,
                    meta: meta(),
                    snapshot_read_ts: Some(ts(1)),
                    record: None,
                    strict: None,
                },
            ]),
        ),
        (
            "commit_writes",
            RangeRequest::CommitWrites(CommitWritesRequest {
                commit: CommitRequest {
                    anchor: anchor(),
                    txn_id: ID,
                    epoch: 0,
                    read_ts: ts(1),
                    commit_ts: ts(8),
                    ignored: Vec::new(),
                    keys: Vec::new(),
                    refresh: Some(reads()),
                },
                writes: vec![
                    (anchor(), VersionValue::Value(Bytes::from_static(b"v"))),
                    (key(), VersionValue::Tombstone),
                ],
                snapshot_read_ts: Some(ts(1)),
            }),
        ),
        (
            "refresh",
            RangeRequest::Refresh {
                txn_id: ID,
                epoch: 2,
                read_ts: ts(1),
                target: ts(8),
                reads: reads(),
            },
        ),
        (
            "verify",
            RangeRequest::Verify {
                txn_id: ID,
                epoch: 2,
                commit_ts: ts(8),
                keys: vec![key()],
            },
        ),
        (
            "put_record",
            RangeRequest::PutRecord {
                anchor: anchor(),
                txn_id: ID,
                record: record(TxnStatus::Staging),
                durable: true,
            },
        ),
        (
            "commit_record",
            RangeRequest::CommitRecord {
                anchor: anchor(),
                txn_id: ID,
            },
        ),
        (
            "resolve",
            RangeRequest::Resolve {
                keys: vec![key()],
                resolution,
                delete_record: Some(anchor()),
            },
        ),
        (
            "get_record",
            RangeRequest::GetRecord {
                anchor: anchor(),
                txn_id: ID,
            },
        ),
        ("find_record", RangeRequest::FindRecord { txn_id: ID }),
        (
            "abort_expired",
            RangeRequest::AbortExpired {
                anchor: anchor(),
                txn_id: ID,
                resolve: vec![anchor()],
            },
        ),
        (
            "query_intent",
            RangeRequest::QueryIntent {
                key: key(),
                txn_id: ID,
                epoch: 2,
                seq: 9,
                staged_at: ts(8),
            },
        ),
        (
            "decide_record",
            RangeRequest::DecideRecord {
                anchor: anchor(),
                txn_id: ID,
                staged_at: ts(8),
                commit: true,
            },
        ),
        ("sync", RangeRequest::Sync),
        (
            "publish_wait",
            RangeRequest::PublishWait {
                waiter: ID,
                anchor: anchor(),
                edge: edge(),
            },
        ),
        (
            "get_wait_edge",
            RangeRequest::GetWaitEdge {
                waiter: ID,
                anchor: anchor(),
                ttl: Duration::from_millis(250),
            },
        ),
        (
            "doom_waiter",
            RangeRequest::DoomWaiter {
                waiter: ID,
                anchor: anchor(),
            },
        ),
        (
            "take_doomed",
            RangeRequest::TakeDoomed {
                waiter: ID,
                anchor: anchor(),
            },
        ),
        (
            "clear_wait",
            RangeRequest::ClearWait {
                waiter: ID,
                anchor: anchor(),
            },
        ),
        // Meta1 in range 1 (PD-540 (d), PD-620; added before frame v1 was released).
        (
            "meta_scan",
            RangeRequest::MetaScan {
                key: b" k".to_vec(),
                limit: 2,
            },
        ),
        (
            "meta_put",
            RangeRequest::MetaPut {
                update: vec![1, 0, 0, 0, 0],
            },
        ),
        // Schema lease drains (ADR-046, PD-747; added before frame v1 was released).
        (
            "schema_drain",
            RangeRequest::SchemaDrain {
                commit_ts: ts(9),
                keys: vec![vec![2, b'd', 0, 0, 0, 100], vec![2, b'n', 0, 0, 0, 0, b's']],
            },
        ),
    ]
}

fn edge() -> crate::deadlock::WaitEdge {
    crate::deadlock::WaitEdge {
        priority: 77,
        start_ts: ts(1),
        holder: *b"fedcba9876543210",
        holder_anchor: b"\x03\x00other".to_vec(),
    }
}

fn responses() -> Vec<(&'static str, std::result::Result<RangeResponse, Error>)> {
    vec![
        (
            "value",
            Ok(RangeResponse::Value {
                value: Some(Bytes::from_static(b"v")),
                fenced: true,
            }),
        ),
        (
            "rows",
            Ok(RangeResponse::Rows {
                rows: vec![(key(), Bytes::from_static(b"v"))],
                fenced: false,
            }),
        ),
        (
            "intents",
            Ok(RangeResponse::Intents(vec![Intent {
                key: key(),
                meta: meta(),
            }])),
        ),
        (
            "uncertain",
            Ok(RangeResponse::Uncertain { existing: ts(3) }),
        ),
        (
            "snapshot_conflict",
            Ok(RangeResponse::SnapshotConflict { existing: ts(3) }),
        ),
        ("changed", Ok(RangeResponse::Changed)),
        (
            "written",
            Ok(RangeResponse::Written {
                ts: ts(6),
                sync: Some(42),
            }),
        ),
        (
            "propose_failed",
            Ok(RangeResponse::ProposeFailed(ReplicaError::NotLeader {
                range_id: 2,
                leader: Some(3),
            })),
        ),
        (
            "refused",
            Ok(RangeResponse::Refused("read refresh failed".into())),
        ),
        (
            "record_gone",
            Ok(RangeResponse::RecordGone(Some(TxnStatus::Aborted))),
        ),
        (
            "verified",
            Ok(RangeResponse::Verified(vec![InFlightWrite {
                key: key(),
                seq: 9,
            }])),
        ),
        (
            "record",
            Ok(RangeResponse::Record(Some(record(TxnStatus::Committed)))),
        ),
        (
            "found",
            Ok(RangeResponse::Found(Some((
                anchor(),
                record(TxnStatus::Pending),
            )))),
        ),
        ("status", Ok(RangeResponse::Status(None))),
        ("present", Ok(RangeResponse::Present(true))),
        ("done", Ok(RangeResponse::Done)),
        ("edge", Ok(RangeResponse::Edge(Some(edge())))),
        (
            "meta",
            Ok(RangeResponse::Meta(vec![vec![2, 0, 1], vec![2, 0, 2]])),
        ),
        ("drained", Ok(RangeResponse::Drained(ts(11)))),
        (
            "txns",
            Ok(RangeResponse::Txns(vec![crate::TxnInfo {
                id: ID,
                user: Some("alice".into()),
                label: None,
                isolation: crate::Isolation::ReadCommitted,
                committing: true,
                start_ts: ts(1),
                read_ts: ts(2),
                write_ts: ts(3),
                keys_written: 4,
                ranges: 5,
                waiting_on: Some(ID),
            }])),
        ),
        ("kill", Ok(RangeResponse::Kill(crate::KillOutcome::TooLate))),
        (
            "queries",
            Ok(RangeResponse::Queries(vec![crate::QueryInfo {
                number: 7,
                user: Some("alice".into()),
                database: "shop".into(),
                statement: "FROM items".into(),
                start_ms: 4,
                txn: Some(ID),
            }])),
        ),
        ("query_stopped", Ok(RangeResponse::QueryStopped(true))),
        (
            "index_use",
            Ok(RangeResponse::IndexUse(vec![crate::IndexUse {
                index_id: 7,
                lookups: 1,
                scans: 2,
                rows: 3,
                last_used_ms: Some(4),
            }])),
        ),
        (
            "fragment_rows",
            Ok(RangeResponse::FragmentRows {
                rows: vec![(b"k".to_vec(), Bytes::from_static(b"v"))],
                fenced: true,
                resume: Some(b"k\x01".to_vec()),
            }),
        ),
        (
            "export_rows",
            Ok(RangeResponse::ExportRows {
                rows: vec![
                    (b"k".to_vec(), Some(Bytes::from_static(b"v"))),
                    (b"k\x01".to_vec(), None),
                ],
                resume: Some(b"k\x02".to_vec()),
            }),
        ),
        (
            "error",
            Err(
                Error::new(ErrorCode::NotLeaseholder, "range 2: not the leaseholder")
                    .with_retryable(true)
                    .with_detail("leader", "3"),
            ),
        ),
    ]
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/formats/range_rpc/1")
}

fn check_fixture(name: &str, bytes: &[u8]) {
    let path = dir().join(name);
    if !path.exists() && std::env::var_os("RUSTEGON_WRITE_FIXTURES").is_some() {
        std::fs::create_dir_all(dir()).unwrap();
        std::fs::write(&path, bytes).unwrap();
    }
    let fixture =
        std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {} missing ({e})", path.display()));
    assert_eq!(fixture, bytes, "{name}: encoder output changed");
}

/// Every truncation, one trailing byte and an unknown version are refused; never a panic.
fn check_damage<T: std::fmt::Debug>(bytes: &[u8], decode: impl Fn(&[u8]) -> DecodeResult<T>) {
    for len in 0..bytes.len() {
        assert!(
            decode(&bytes[..len]).is_err(),
            "prefix of {len} bytes accepted"
        );
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(decode(&longer).is_err(), "trailing byte accepted");
    let mut version = bytes.to_vec();
    version[0] = 2;
    assert!(decode(&version).is_err(), "unknown version accepted");
}

#[test]
fn pd_551_request_frames_v1_match_their_fixtures_and_round_trip() {
    for (name, request) in requests() {
        let bytes = encode_request(7, ts(4), Some(Duration::from_millis(1500)), &request);
        check_fixture(&format!("request_{name}.bin"), &bytes);
        let frame = decode_request(&bytes).unwrap();
        assert_eq!(frame.range_id, 7);
        assert_eq!(frame.clock, ts(4));
        assert_eq!(frame.deadline, Some(Duration::from_millis(1500)));
        assert_eq!(frame.request, request, "{name}");
        check_damage(&bytes, decode_request);
    }
}

#[test]
fn pd_551_response_frames_v1_match_their_fixtures_and_round_trip() {
    for (name, outcome) in responses() {
        let bytes = encode_response(ts(4), &outcome);
        check_fixture(&format!("response_{name}.bin"), &bytes);
        let (clock, decoded) = decode_response(&bytes).unwrap();
        assert_eq!(clock, ts(4));
        // Responses carry errors without `PartialEq`: compare what they encode to.
        assert_eq!(encode_response(clock, &decoded), bytes, "{name}");
        check_damage(&bytes, decode_response);
    }
}

#[test]
fn pd_551_unknown_tags_and_lying_counts_are_refused() {
    let mut frame = encode_request(1, ts(0), None, &RangeRequest::Sync);
    *frame.last_mut().unwrap() = 99;
    assert!(decode_request(&frame).is_err());
    let mut frame = encode_response(ts(0), &Ok(RangeResponse::Done));
    *frame.last_mut().unwrap() = 99;
    assert!(decode_response(&frame).is_err());
    // A key list claiming 2^32-1 items in a tiny frame (a Verify cut before its key count).
    let mut frame = encode_request(
        1,
        ts(0),
        None,
        &RangeRequest::Verify {
            txn_id: ID,
            epoch: 0,
            commit_ts: ts(0),
            keys: Vec::new(),
        },
    );
    frame.truncate(frame.len() - 4);
    frame.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    assert!(decode_request(&frame).is_err());
    // Deterministic garbage: errors, never panics.
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for len in 0..200 {
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_be_bytes()[0]
            })
            .collect();
        let _ = decode_request(&bytes);
        let _ = decode_response(&bytes);
    }
}

#[test]
fn pd_551_not_leader_errors_keep_their_leader_across_the_wire() {
    let err = wire_error(TxnError::Replica(ReplicaError::NotLeader {
        range_id: 4,
        leader: Some(3),
    }));
    assert_eq!(err.code(), ErrorCode::NotLeaseholder);
    let bytes = encode_response(ts(0), &Err(err));
    let (_, outcome) = decode_response(&bytes).unwrap();
    let back = txn_error(outcome.unwrap_err());
    assert!(matches!(
        back,
        TxnError::Replica(ReplicaError::NotLeader {
            leader: Some(3),
            ..
        })
    ));
    assert!(back.is_retryable());
    let gc = txn_error(Error::new(ErrorCode::from_code(2007).unwrap(), "below GC"));
    assert_eq!(gc.code().code(), 2007);
}
