// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range addressing on a store (FR-SHD-001; distributed-architecture.md §3; PD-442, PD-443):
//! descriptors v2 and their meta1 entries written at init, the v1 → v2 rewrite at open, and
//! the range cache reading meta1 from the engine.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{path::Path, sync::Arc};

use common::{LSM_DIR, engine_options};
use rustegon_cluster::{
    raft_apply::membership_key,
    range_cache::{DEFAULT_RANGE_CACHE_ENTRIES, RangeCache},
    range_desc::{
        MetaReader, RangeDescriptor, ReplicaType, descriptor_key, init_descriptors, meta1_key,
        read_descriptors, route,
    },
};
use rustegon_mvcc::{ReplicaCommand, Timestamp, meta_key, version_key};
use rustegon_raft::group::Membership;
use rustegon_sim::SimFileSystem;
use rustegon_storage::{LsmEngine, WriteBatch};

fn db(id: u8) -> Vec<u8> {
    vec![0x03, 0, 0, 0, 0, id]
}

fn split_keys() -> Vec<Vec<u8>> {
    vec![db(2), [db(2), vec![0, 0, 0, 5]].concat(), db(7)]
}

fn put(key: &[u8]) -> ReplicaCommand {
    let mut batch = WriteBatch::new();
    batch.put(key, vec![1]);
    ReplicaCommand::new(Timestamp::new(1, 0), batch)
}

/// The descriptor v1 bytes of `d` (format of `range_descriptor/1`).
fn encode_v1(d: &RangeDescriptor) -> Vec<u8> {
    let mut out = vec![1];
    out.extend(d.range_id.to_be_bytes());
    for key in [&d.start, &d.end] {
        out.extend(u32::try_from(key.len()).unwrap().to_be_bytes());
        out.extend(key);
    }
    out
}

#[test]
fn fr_shd_001_meta1_entries_are_written_at_init_and_route_every_key() {
    let fs = Arc::new(SimFileSystem::new());
    let open =
        || Arc::new(LsmEngine::open(fs.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
    let descriptors =
        init_descriptors(&open(), &split_keys(), &Membership::voters([3, 1, 2])).unwrap();
    assert_eq!(descriptors.len(), 4);
    for d in &descriptors {
        assert_eq!(d.generation, 1);
        let ids: Vec<(u64, u64, ReplicaType)> = d
            .replicas
            .iter()
            .map(|r| (r.replica_id, r.node_id, r.replica_type))
            .collect();
        assert_eq!(
            ids,
            [1, 2, 3].map(|id| (id, id, ReplicaType::Voter)),
            "range {}",
            d.range_id
        );
        assert_eq!(d.next_replica_id, 4);
    }
    // Durable at once (the engine has no WAL: a reopen sees flushed data only), in end order.
    let engine = open();
    assert_eq!(engine.scan_meta(&[], 10).unwrap(), descriptors);
    assert_eq!(read_descriptors(&engine).unwrap(), descriptors);

    let cache = RangeCache::new(engine.clone(), DEFAULT_RANGE_CACHE_ENTRIES);
    let collection =
        |db_id: u8, coll: u8, tail: &[u8]| [&db(db_id)[..], &[0, 0, 0, coll, b'D'], tail].concat();
    let mut keys = vec![vec![0x02, b'c'], vec![0x02, b'm']];
    for (db_id, coll) in [
        (1, 9),
        (2, 0),
        (2, 4),
        (2, 5),
        (6, 0xFF),
        (7, 0),
        (0xFF, 0xFF),
    ] {
        keys.push(collection(db_id, coll, &[]));
        keys.push(collection(db_id, coll, &[0x00]));
        keys.push(collection(db_id, coll, &[0xFF; 3]));
    }
    for key in keys {
        // The range the node's routing gives for every engine key of the logical key.
        let expected = route(&descriptors, &put(&meta_key(&key))).unwrap();
        assert_eq!(
            route(&descriptors, &put(&version_key(&key, Timestamp::new(5, 1)))).unwrap(),
            expected
        );
        let found = cache.range_for(&key).unwrap();
        assert_eq!(found.range_id, expected, "{key:02x?} {found:02x?}");
        assert_eq!(found, descriptors[usize::try_from(expected).unwrap() - 1]);
    }
    // A range holds its start key, not its end key.
    for d in &descriptors {
        assert_eq!(cache.range_for(&d.start).unwrap(), *d);
    }
    assert_eq!(cache.len(), 4);
    let span = cache.ranges_for(&db(2), &db(7)).unwrap();
    assert_eq!(span.iter().map(|d| d.range_id).collect::<Vec<_>>(), [2, 3]);
}

#[test]
fn fr_shd_001_v1_descriptors_are_rewritten_as_v2_at_open() {
    let fs = Arc::new(SimFileSystem::new());
    let open = || LsmEngine::open(fs.clone(), Path::new(LSM_DIR), engine_options()).unwrap();
    // A store of the previous binary: v1 descriptors, no meta1, range 2 with a learner added.
    let v1 = rustegon_cluster::range_desc::pre_split(&split_keys()).unwrap();
    let engine = open();
    let mut batch = WriteBatch::new();
    for d in &v1 {
        batch.put(&descriptor_key(d.range_id), encode_v1(d));
    }
    let changed = Membership {
        voters: vec![1, 2],
        learners: vec![4],
        ..Membership::default()
    };
    batch.put(&membership_key(2), changed.encode());
    engine.write(&batch).unwrap();
    engine.flush().unwrap();
    drop(engine);

    let bootstrap = Membership::voters([1, 2, 3]);
    let upgraded = init_descriptors(&open(), &split_keys(), &bootstrap).unwrap();
    for (old, new) in v1.iter().zip(&upgraded) {
        assert!(old.same_bounds(new));
        assert_eq!(new.generation, 1);
        let expected = if new.range_id == 2 {
            &changed
        } else {
            &bootstrap
        };
        assert_eq!(*new, old.clone().with_membership(expected));
    }
    assert_eq!(
        upgraded[1]
            .replicas
            .iter()
            .map(|r| (r.replica_id, r.replica_type))
            .collect::<Vec<_>>(),
        [
            (1, ReplicaType::Voter),
            (2, ReplicaType::Voter),
            (4, ReplicaType::Learner)
        ]
    );
    let engine = open();
    for d in &upgraded {
        let stored = engine
            .get(&descriptor_key(d.range_id), None)
            .unwrap()
            .unwrap();
        assert_eq!(stored, d.encode(), "v2 on disk");
        assert_eq!(
            engine.get(&meta1_key(&d.end), None).unwrap().unwrap(),
            d.encode()
        );
    }
    // Later opens keep the v2 descriptors (another bootstrap does not change them).
    assert_eq!(
        init_descriptors(&engine, &split_keys(), &Membership::voters([9])).unwrap(),
        upgraded
    );

    // A store with v2 descriptors and a missing meta1 entry gets it back at open.
    let mut batch = WriteBatch::new();
    batch.delete(&meta1_key(&upgraded[2].end));
    engine.write(&batch).unwrap();
    engine.flush().unwrap();
    drop(engine);
    assert_eq!(
        init_descriptors(&open(), &split_keys(), &bootstrap).unwrap(),
        upgraded
    );
    assert_eq!(open().scan_meta(&[], 10).unwrap(), upgraded);
}
