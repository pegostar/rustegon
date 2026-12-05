// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Multi-Raft driver over raft-rs: log store, snapshots and quiescence.
//!
//! M2 provides the per-node segmented Raft [`logstore`] (ADR-009, replication.md §2), which backs
//! a single-voter local replica. M5 adds [`group`], one Raft group over raft-rs on that log
//! store, and [`driver`], which runs the node's groups with one log write per pass; the
//! `Replica` over a group follows; [`snapshot`] holds the snapshot types and the log truncation
//! rule under replication; [`wire`] the frames of the peer transport.

pub mod driver;
pub mod group;
pub mod logstore;
pub mod settings;
pub mod snapshot;
pub mod wire;

pub use logstore::{
    Entry, HardState, LogBatch, LogStore, LogStoreError, LogStoreOptions, RecoveryInfo,
    SealedSegment, SegmentEntry, SegmentKey, SegmentReader, read_segment,
};
pub use settings::RaftSettings;
pub use snapshot::{SnapshotData, SnapshotSource, SnapshotStatus, truncation_index};
