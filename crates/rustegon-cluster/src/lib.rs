// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cluster membership: gossip, liveness, meta ranges, range cache, routing, allocation, splits and merges.
//!
//! M2 provides the Raft-less single-voter [`LocalReplica`] implementing
//! [`rustegon_mvcc::Replica`]; M5 adds the Raft replica ([`raft_replica`]) and the peer transport
//! between nodes ([`peer`]); the cluster services arrive in M6.

pub mod clock_offset;
pub mod closed_ts;
pub mod lease;
pub mod local_replica;
pub mod peer;
pub mod raft_apply;
pub mod raft_replica;
pub mod raft_snapshot;
pub mod range_desc;
pub mod replication_lag;
pub mod staging;

pub use local_replica::{
    CHECKPOINT_FLUSH_ATTEMPTS, LOCAL_REPLICA_ID, LOCAL_TERM, LocalReplica, LocalReplicaConfig,
    ReplicaCheckpoint,
};
