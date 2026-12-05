// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Raft snapshots of a range (replication.md §6; FR-REP-001, TC-REP-004): generation on a
//! leader, atomic installation across a crash at every file-system operation, and the log half
//! of an interrupted installation finished at the next open. The installation under load in a
//! three-replica group is the simulation test `tc_rep_004_*` of `rustegon-sim`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
};

use common::{LOG_DIR, LSM_DIR, Op, RANGE, command, engine_options};
use rustegon_cluster::{
    raft_replica::{RaftReplica, RaftStore, RangeOptions, Transport},
    raft_snapshot,
    staging::SpillTo,
};
use rustegon_mvcc::{RangeAppliedState, Replica, replica::read_applied_state};
use rustegon_raft::{
    LogStore, LogStoreOptions, SnapshotData,
    group::{Membership, PeerMessage},
    settings::DEFAULT_LOG_RETENTION_ENTRIES,
};
use rustegon_sim::{CrashMode, SimFileSystem, workload::rng::SimRng};
use rustegon_sim_api::OpenMode;
use rustegon_storage::LsmEngine;

/// A group of one has nobody to talk to.
struct Nowhere;

impl Transport for Nowhere {
    fn send(&self, _range_id: u64, _message: PeerMessage) {}
}

fn engine(fs: &Arc<SimFileSystem>) -> Arc<LsmEngine> {
    Arc::new(LsmEngine::open(fs.clone(), Path::new(LSM_DIR), engine_options()).unwrap())
}

/// A single-voter replica of [`RANGE`] on `fs` (it leads at once).
fn open(fs: &Arc<SimFileSystem>) -> Arc<RaftStore> {
    let options = LogStoreOptions {
        segment_size: 1 << 20,
        encryption: None,
        archive_floor: None,
    };
    let log = LogStore::open(fs.clone(), Path::new(LOG_DIR), options).unwrap();
    let store = Arc::new(RaftStore::new(
        engine(fs),
        Arc::new(Mutex::new(log)),
        Arc::new(Nowhere),
    ));
    store
        .open_range(&RangeOptions {
            range_id: RANGE,
            replica_id: 1,
            bootstrap: Membership::voters([1]),
            election_ticks: 10,
            heartbeat_ticks: 2,
            election_jitter_ticks: 1,
            log_retention_entries: DEFAULT_LOG_RETENTION_ENTRIES,
        })
        .unwrap();
    store
}

/// Every key of the engine below the end of the layout, the range-local ones included.
fn contents(engine: &LsmEngine) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut it = engine.iterator(None).unwrap();
    it.seek(&[]).unwrap();
    while it.valid() {
        out.insert(it.key().to_vec(), it.value().to_vec());
        it.next().unwrap();
    }
    out
}

/// A replica on its own disk that applied `n` puts of `value` (keys `0..n`), flushed.
fn replica_with(n: u8, value: u8) -> (Arc<SimFileSystem>, Arc<RaftStore>) {
    let fs = Arc::new(SimFileSystem::new());
    let store = open(&fs);
    let replica = RaftReplica::new(store.clone(), RANGE, None);
    for k in 0..n {
        replica
            .propose(
                command(&[Op::Put(k, vec![value; 3])], u64::from(k) + 1),
                None,
            )
            .unwrap();
    }
    store.engine().flush().unwrap();
    (fs, store)
}

/// The source: ten keys, one of them deleted afterwards (a key the target holds must go).
fn source() -> (BTreeMap<Vec<u8>, Vec<u8>>, SnapshotData) {
    let (_fs, store) = replica_with(10, 0xA);
    RaftReplica::new(store.clone(), RANGE, None)
        .propose(command(&[Op::Delete(3)], 20), None)
        .unwrap();
    let snapshot = raft_snapshot::generate(store.engine(), RANGE).unwrap();
    assert_eq!(snapshot.index, store.applied_state(RANGE).applied_index);
    assert_eq!(
        snapshot.membership, None,
        "no membership change was applied"
    );
    (contents(store.engine()), snapshot)
}

/// TC-REP-004, installation half: whatever file-system operation a crash interrupts, the
/// reopened engine holds either its old state (applied state, data and all) or exactly the
/// snapshot's — never a mix (`raft_snapshot` module docs).
#[test]
fn tc_rep_004_snapshot_install_is_atomic_across_a_crash_at_every_operation() {
    let (expected, snapshot) = source();
    let mut outcomes = [0u32; 2];
    for halt in 0.. {
        let mode = CrashMode::ALL[halt % CrashMode::ALL.len()];
        // The target holds other values for some of the same keys, and keys the source lacks.
        let (fs, store) = replica_with(5, 0xB);
        let old_state = store.applied_state(RANGE);
        let old = contents(store.engine());
        let target = Arc::clone(store.engine());
        drop(store);
        fs.halt_after_ops(halt as u64);
        let installed = raft_snapshot::install(&target, RANGE, &snapshot);
        let completed = installed.is_ok() && !fs.is_halted();
        drop(target);
        fs.crash(halt as u64, mode);
        let reopened = engine(&fs);
        let state = read_applied_state(&reopened, RANGE).unwrap();
        let now = contents(&reopened);
        if state == old_state {
            assert!(!completed, "halt {halt}: an acknowledged install was lost");
            assert_eq!(now, old, "halt {halt}: old applied state with other data");
            outcomes[0] += 1;
        } else {
            assert_eq!(
                (state.applied_index, state.applied_term),
                (snapshot.index, snapshot.term),
                "halt {halt}"
            );
            assert_eq!(
                now, expected,
                "halt {halt}: new applied state with other data"
            );
            outcomes[1] += 1;
        }
        if completed {
            break;
        }
    }
    assert!(outcomes[0] > 0 && outcomes[1] > 0, "{outcomes:?}");
}

/// TC-REP-004, log half: a crash after the engine took the snapshot but before the log was
/// replaced leaves a log that does not hold the applied entry; the open replaces it by one
/// positioned after the snapshot, and the replica goes on from there.
#[test]
fn tc_rep_004_open_finishes_an_interrupted_install() {
    let (expected, snapshot) = source();
    let (fs, store) = replica_with(4, 0xB);
    let (first, last) = store.log_bounds(RANGE);
    assert!(
        last < snapshot.index,
        "the target's log ends before the snapshot"
    );
    raft_snapshot::install(store.engine(), RANGE, &snapshot).unwrap();
    // The crash: the log write that would follow the ingest never happens.
    drop(store);
    assert_eq!(first, 1);

    let store = open(&fs);
    // The open replaced the log; the replica then led in a new term and appended its entry.
    let (first, last) = store.log_bounds(RANGE);
    assert_eq!((first, last), (snapshot.index + 1, snapshot.index + 1));
    let state: RangeAppliedState = store.applied_state(RANGE);
    assert_eq!(state.applied_index, snapshot.index + 1);
    let user = |mut c: BTreeMap<Vec<u8>, Vec<u8>>| c.split_off(&vec![0x03]);
    assert_eq!(user(contents(store.engine())), user(expected));

    // The replica leads again (a later term) and appends after the snapshot.
    let replica = RaftReplica::new(store.clone(), RANGE, None);
    let next = replica
        .propose(command(&[Op::Put(11, vec![1])], 30), None)
        .unwrap();
    assert!(next.applied_index > snapshot.index);
    drop(replica);
    drop(store);
    let store = open(&fs);
    // Everything came back, and the new leader appended its empty entry after it.
    assert_eq!(
        store.applied_state(RANGE).applied_index,
        next.applied_index + 1
    );
}

/// TC-REP-007, unit half on a replica: the log is purged only up to what is flushed to SSTs,
/// and an open refuses a log purged past the engine.
#[test]
fn tc_rep_007_raft_replica_purges_only_flushed_entries() {
    let fs = Arc::new(SimFileSystem::new());
    let store = open(&fs);
    let replica = RaftReplica::new(store.clone(), RANGE, None);
    for k in 0..6u8 {
        replica
            .propose(command(&[Op::Put(k, vec![k])], u64::from(k) + 1), None)
            .unwrap();
    }
    let applied = store.applied_state(RANGE).applied_index;
    // Nothing flushed since the open (index 0): nothing may go.
    assert_eq!(store.durable_index(RANGE), 0);
    assert_eq!(store.log_bounds(RANGE).0, 1);
    store.engine().flush().unwrap();
    // The purge is planned after the next round and rides with the batch after it.
    for k in 6..8u8 {
        replica
            .propose(command(&[Op::Put(k, vec![k])], u64::from(k) + 1), None)
            .unwrap();
    }
    assert_eq!(store.durable_index(RANGE), applied);
    let (first, _) = store.log_bounds(RANGE);
    assert_eq!(first, applied + 1, "flushed entries are purged");
    assert_eq!(store.purge_violations(), 0);
    // A restart loses the unflushed commands; the log still holds them.
    let before = store.applied_state(RANGE);
    drop(replica);
    drop(store);
    let store = open(&fs);
    assert_eq!(
        store.applied_state(RANGE).applied_index,
        before.applied_index + 1,
        "replayed, then the empty entry of the new term"
    );
}

/// PD-296, leader side: a snapshot larger than the staging threshold is generated into an
/// encrypted staging file, not memory. The payload read back from the file is byte for byte
/// the one generated in memory, installs on another replica, no plaintext value reaches the
/// leader's disk, and the file is deleted with the last handle. (What a generation holds in
/// memory is bounded by the spill: `staging::tests`.)
#[test]
fn fr_rep_001_large_snapshot_is_generated_into_an_encrypted_staging_file() {
    let fs = Arc::new(SimFileSystem::new());
    let store = open(&fs);
    let replica = RaftReplica::new(store.clone(), RANGE, None);
    // 200 incompressible values of 16 KiB (xorshift): about 3 MiB, 48 times the threshold.
    let value = |k: u8| -> Vec<u8> {
        let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(k);
        (0..16_384)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect()
    };
    for k in 0..200u8 {
        replica
            .propose(command(&[Op::Put(k, value(k))], u64::from(k) + 1), None)
            .unwrap();
    }
    store.engine().flush().unwrap();
    let threshold = 64 << 10;
    let dir = Path::new("/staging");
    rustegon_sim_api::FileSystem::create_dir_all(&*fs, dir).unwrap();
    let spill = SpillTo {
        fs: fs.clone(),
        rng: Arc::new(SimRng::new(5)),
        path: dir.join("out-1.snap"),
        threshold,
    };
    let (staged, payload) =
        raft_snapshot::generate_spilled(store.engine(), RANGE, Some(spill)).unwrap();
    let payload = payload.expect("past the threshold the payload is staged");
    assert!(staged.data.is_empty(), "the payload is not in memory");
    let in_memory = raft_snapshot::generate(store.engine(), RANGE).unwrap();
    assert_eq!(
        (staged.index, staged.term, &staged.membership),
        (in_memory.index, in_memory.term, &in_memory.membership)
    );
    let size = payload.size().unwrap();
    assert!(size > 40 * threshold, "{size}");
    let mut bytes = vec![0u8; usize::try_from(size).unwrap()];
    for (i, piece) in bytes.chunks_mut(1 << 20).enumerate() {
        payload.read_exact_at(piece, i as u64 * (1 << 20)).unwrap();
    }
    assert_eq!(bytes, in_memory.data, "same payload as in memory");

    // Encrypted at rest: no value's pattern on the leader's disk outside the engine.
    let files = rustegon_sim_api::FileSystem::read_dir(&*fs, dir).unwrap();
    assert_eq!(files.len(), 1);
    let file = rustegon_sim_api::FileSystem::open(&*fs, &files[0], OpenMode::Read).unwrap();
    let mut disk = vec![0u8; usize::try_from(file.size().unwrap()).unwrap()];
    file.read_exact_at(&mut disk, 0).unwrap();
    let probe = &value(7)[..64];
    assert!(!disk.windows(64).any(|w| w == probe), "plaintext on disk");

    // Installs on another replica straight from the staged payload.
    let (_target_fs, target) = replica_with(5, 0xB);
    let position = (staged.index, staged.term);
    raft_snapshot::install_from(target.engine(), RANGE, position, &payload).unwrap();
    assert_eq!(contents(target.engine()), contents(store.engine()));

    drop(payload);
    drop(file);
    assert!(
        rustegon_sim_api::FileSystem::read_dir(&*fs, dir)
            .unwrap()
            .is_empty(),
        "the staging file goes with its last handle"
    );
}
