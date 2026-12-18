// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Raft snapshots and the log truncation rule of a group (replication.md §2 "Purge", §6;
//! FR-REP-001, TC-REP-004, TC-REP-007).
//!
//! The Raft layer does not know what a range's state is made of: a [`SnapshotSource`] (the
//! node's engine, `rustegon-cluster`) builds the opaque [`SnapshotData::data`] on the leader,
//! and the driver's [`Sink`](crate::driver::Sink) installs it on the receiver. raft-rs only sees
//! the index, the term and the configuration.

use crate::group::Membership;

/// A range's state at one applied log position (replication.md §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotData {
    /// Index of the last entry whose effects the snapshot holds.
    pub index: u64,
    /// Term of that entry.
    pub term: u64,
    /// The configuration in force at `index`. A source answers `None` when the range never
    /// applied a membership change: the group then uses the configuration it was opened with.
    pub membership: Option<Membership>,
    /// The state itself, in the source's format (for a range: snapshot payload v1 of
    /// `rustegon-cluster`, a sequence of SSTs).
    pub data: Vec<u8>,
}

/// Builds snapshots on a leader whose followers need entries it purged.
///
/// Called by raft-rs while the driver runs (inside a step, tick or pass), so it must not call
/// back into the driver. It may refuse (`Err`): raft-rs then tries again later, and the error is
/// logged.
pub trait SnapshotSource: Send + Sync {
    /// The state of `group` at the node's applied index, for its replica `to` (a source that
    /// stages large snapshots on disk keeps at most one per follower). `None`: it is being
    /// generated off the caller's thread (raft-rs asks again, as for any refusal) — a source
    /// must not hold its caller (a Raft pass, with its groups locked) for a long generation.
    ///
    /// # Errors
    /// Why no snapshot can be built now (storage errors, a store layout it cannot cover).
    fn snapshot(&self, group: u64, to: u64) -> Result<Option<SnapshotData>, String>;
}

/// What became of a snapshot a leader sent ([`crate::group::RaftGroup::report_snapshot`]).
/// raft-rs stops replicating to a follower once it sent it a snapshot, until it hears back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotStatus {
    /// Handed to the follower; its append response then resumes replication.
    Delivered,
    /// Lost or refused on the way: the leader probes the follower again after a heartbeat.
    Failed,
}

/// The highest index a group may purge from its log (replication.md §2 "Purge"):
/// `min(durable, slowest follower's match index)` over the followers whose match index is
/// within `retention` entries of `durable`; a follower further behind is left to a snapshot.
///
/// `durable` is the highest index whose effects are applied **and** flushed to SSTs on this
/// replica: after a crash the engine comes back exactly there, so the entries after it must still
/// be in the log (TC-REP-007). `followers` holds the match indexes of the other members when
/// this replica leads (none otherwise: a follower keeps no log for others).
///
/// Liveness is not looked at: a follower that is down is held for at most `retention` entries,
/// like a live one, which is what bounds the log either way (a deviation from "live" in §2 that
/// only keeps more).
#[must_use]
pub fn truncation_index(
    durable: u64,
    followers: impl IntoIterator<Item = u64>,
    retention: u64,
) -> u64 {
    followers
        .into_iter()
        .filter(|matched| matched.saturating_add(retention) >= durable)
        .fold(durable, u64::min)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn tc_rep_007_truncation_keeps_what_followers_within_retention_need() {
        assert_eq!(
            truncation_index(100, [], 10),
            100,
            "a follower keeps no log for others"
        );
        assert_eq!(truncation_index(100, [95, 98], 10), 95);
        assert_eq!(
            truncation_index(100, [80, 98], 10),
            98,
            "80 is left to a snapshot"
        );
        assert_eq!(
            truncation_index(100, [120], 10),
            100,
            "never past the durable index"
        );
        assert_eq!(
            truncation_index(5, [0], 10),
            0,
            "a new learner within retention"
        );
    }

    proptest! {
        /// TC-REP-007, unit half: whatever the followers do, the purge never reaches past what
        /// this replica has durably applied, never drops an entry a follower within retention
        /// still needs, and frees everything beyond the retention budget.
        #[test]
        fn tc_rep_007_truncation_index_bounds(
            durable in 0u64..1000,
            followers in proptest::collection::vec(0u64..1200, 0..5),
            retention in 0u64..300,
        ) {
            let up_to = truncation_index(durable, followers.iter().copied(), retention);
            prop_assert!(up_to <= durable);
            for matched in &followers {
                if matched + retention >= durable {
                    prop_assert!(up_to <= *matched);
                }
            }
            prop_assert!(up_to >= durable.saturating_sub(retention));
        }
    }
}
