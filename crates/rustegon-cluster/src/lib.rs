// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cluster membership: gossip, liveness, meta ranges, range cache, routing, allocation, splits and merges.
//!
//! M2 provides the Raft-less single-voter [`LocalReplica`] implementing
//! [`rustegon_mvcc::Replica`]; M5 adds the Raft replica ([`raft_replica`]) and the peer transport
//! between nodes ([`peer`]); the cluster services arrive in M6.

pub mod advertise;
pub mod allocator;
pub mod capacity;
pub mod clock_offset;
pub mod closed_ts;
pub mod gc_floor;
pub mod lease;
pub mod lease_balance;
pub mod liveness;
pub mod local_replica;
pub mod locality;
pub mod meta1;
pub mod peer;
pub mod raft_apply;
pub mod raft_replica;
pub mod raft_snapshot;
pub mod range_cache;
pub mod range_desc;
pub mod range_split;
pub mod replica_gc;
pub mod replica_tombstone;
pub mod replication_lag;
pub mod space;
pub mod split_queue;
pub mod staging;
pub mod version;

/// The fault points of this crate (`rustegon_sim_api::fault`, PD-490), for harnesses that
/// enumerate them: the apply path of a committed entry and the proposal path of a leader.
pub const FAULT_POINTS: &[&str] = &[
    "cluster.apply.before_write",
    "cluster.apply.after_write",
    "cluster.propose.after_append",
];

/// The fault points of splits and merges (`raft_replica` admin module, PD-546): the in-memory
/// halves of an applied split or merge. Apart from [`FAULT_POINTS`], which every workload
/// reaches; these only a workload that splits and merges does.
pub const SPLIT_FAULT_POINTS: &[&str] = &[
    "cluster.split.before_open",
    "cluster.merge.before_destroy",
    "cluster.destroy.after_engine",
];

pub use local_replica::{
    CHECKPOINT_FLUSH_ATTEMPTS, LOCAL_REPLICA_ID, LOCAL_TERM, LocalReplica, LocalReplicaConfig,
    ReplicaCheckpoint,
};
