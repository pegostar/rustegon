// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Replica GC (distributed-architecture.md §5 "Replica GC"; replication.md §2 "Replica GC";
//! FR-SHD-003, PD-700): which local replicas a store may destroy because they are no longer
//! part of their range, judged against **committed** descriptors only.
//!
//! A replica learns its own removal by applying it (`admin` `destroy_removed`, PD-671). One
//! removed while it was cut off never does: its range's leader stops sending to it once it
//! applied the removal. Such a stale replica keeps its keys, and a newer range over them (a
//! range split off while it lagged, the range a merge widened, a new replica of the same node)
//! waits for them for ever (`before_install` of a replica created for a leader's message,
//! PD-670). The same holds for a range a merge subsumed while this replica was cut off, and for
//! a replica created for a leader's message whose snapshot never came.
//!
//! [`verdict`] decides from the local replica's descriptor and the descriptors of a source
//! that holds only committed states: meta1 (written from applied descriptors, resolved by
//! generation, PD-620) or the applied descriptors of the ranges' replicas. Such a source may
//! **lag** but never runs ahead; every rule below therefore requires a strictly **higher
//! generation** than the local replica's, so a lagging source only delays a collection:
//! - **Removed**: the source holds the same range at a higher generation and this node is not
//!   among its replicas (voters or learners). The configuration change that removed this node
//!   committed (some replica applied it).
//! - **Merged**: the source's range holding this replica's start key is another range at a
//!   higher generation. A range's start key never changes during its life (a split keeps the
//!   left part, a merge widens the left range to the right) and range ids are never reused,
//!   so for the start key's holders, whose generations strictly increase (meta1's rule), a
//!   holder newer than this replica that is not this range means the range is gone (merged
//!   away). Collected only when this node holds no initialized replica of that holder: an
//!   initialized member takes the subsumed range over itself (it applies the merge, or a
//!   snapshot that condemns it), and keeping the data lets it do so in place.
//! - Anything else is **kept**: range 1 (it never moves, PD-672), a member at any generation
//!   (it catches up by its log or a snapshot), a source with nothing newer.
//!
//! The store adds what only it can check, under the range's worker lock, at the moment of the
//! destruction (`RaftStore::collect_replica_garbage`): the replica has not heard from a leader
//! for [`QUIET_ELECTIONS`] election timeouts and does not lead. Why that makes the destruction
//! safe even though replica ids are node ids (PD-670) and the node may be added again at any
//! time is argued there.

use crate::range_desc::{FIRST_RANGE_ID, RangeDescriptor};

/// How many election timeouts a replica must have gone without a leader's message before it
/// is collected (`RaftStore::collect_replica_garbage`).
pub const QUIET_ELECTIONS: u64 = 3;

/// What replica GC does with one local replica ([`verdict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Still (possibly) part of its range, or nothing newer known.
    Keep,
    /// The range exists without this node at a higher generation.
    Removed {
        /// The generation that shows it.
        generation: u64,
    },
    /// The range is gone: another range holds its start key at a higher generation.
    Merged {
        /// That range.
        into: u64,
        /// Its generation.
        generation: u64,
    },
}

/// The verdict for this node's (`node`) replica `local` against the committed descriptors
/// `source` (module docs). `local_holds(id)` says whether this store holds an initialized
/// replica of range `id`. `uninit` marks a replica created for a leader's message that never
/// installed its first snapshot: its descriptor is a placeholder over no key, so only the
/// "removed" rule applies to it.
#[must_use]
pub fn verdict(
    local: &RangeDescriptor,
    uninit: bool,
    node: u64,
    source: &[RangeDescriptor],
    local_holds: impl Fn(u64) -> bool,
) -> Verdict {
    if local.range_id == FIRST_RANGE_ID {
        return Verdict::Keep;
    }
    if let Some(same) = source.iter().find(|d| d.range_id == local.range_id) {
        let member = same.replicas.iter().any(|r| r.node_id == node);
        return if same.generation > local.generation && !member {
            Verdict::Removed {
                generation: same.generation,
            }
        } else {
            Verdict::Keep
        };
    }
    if uninit {
        return Verdict::Keep;
    }
    match source.iter().find(|d| d.contains_key(&local.start)) {
        Some(holder)
            if holder.generation > local.generation
                && holder.range_id != local.range_id
                && holder.range_id != FIRST_RANGE_ID
                && !local_holds(holder.range_id) =>
        {
            Verdict::Merged {
                into: holder.range_id,
                generation: holder.generation,
            }
        }
        _ => Verdict::Keep,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::range_desc::{ReplicaDescriptor, ReplicaType};

    fn replica(n: u64) -> ReplicaDescriptor {
        ReplicaDescriptor {
            replica_id: n,
            node_id: n,
            store_id: n,
            replica_type: ReplicaType::Voter,
        }
    }

    fn desc(id: u64, generation: u64, start: &[u8], end: &[u8], nodes: &[u64]) -> RangeDescriptor {
        let mut d = RangeDescriptor::bounded(id, start.to_vec(), end.to_vec());
        d.generation = generation;
        d.replicas = nodes.iter().map(|n| replica(*n)).collect();
        d
    }

    #[test]
    fn pd_700_removed_needs_a_higher_generation_without_this_node() {
        let local = desc(1000, 3, b"\x03a", b"\x03z", &[1, 2, 3]);
        let none = |_| false;
        // Newer, without node 3: removed.
        let src = [desc(1000, 8, b"\x03a", b"\x03m", &[1, 2, 4])];
        assert_eq!(
            verdict(&local, false, 3, &src, none),
            Verdict::Removed { generation: 8 }
        );
        // Newer, with node 3 (a lagging member, or added again): kept.
        let src = [desc(1000, 8, b"\x03a", b"\x03m", &[1, 2, 3])];
        assert_eq!(verdict(&local, false, 3, &src, none), Verdict::Keep);
        // A lagging source (same or older generation): kept.
        for g in [2, 3] {
            let src = [desc(1000, g, b"\x03a", b"\x03z", &[1, 2])];
            assert_eq!(verdict(&local, false, 3, &src, none), Verdict::Keep);
        }
        // A learner counts as a member.
        let mut d = desc(1000, 9, b"\x03a", b"\x03m", &[1, 2, 4]);
        let mut learner = replica(3);
        learner.replica_type = ReplicaType::Learner;
        d.replicas.push(learner);
        assert_eq!(verdict(&local, false, 3, &[d], none), Verdict::Keep);
    }

    #[test]
    fn pd_700_merged_needs_another_newer_holder_of_the_start_key() {
        let local = desc(1001, 3, b"\x03m", b"", &[1, 2, 3]);
        let src = [desc(1003, 7, b"\x03a", b"", &[1, 2, 3])];
        assert_eq!(
            verdict(&local, false, 3, &src, |_| false),
            Verdict::Merged {
                into: 1003,
                generation: 7
            }
        );
        // This node holds the merged range initialized: it takes the subsumed one over.
        assert_eq!(
            verdict(&local, false, 3, &src, |id| id == 1003),
            Verdict::Keep
        );
        // An older holder of the start key (meta1 lagging behind the split that made 1001).
        let src = [desc(1000, 2, b"\x03a", b"", &[1, 2, 3])];
        assert_eq!(verdict(&local, false, 3, &src, |_| false), Verdict::Keep);
        // Range 1 is never collected, nor judged merged into range 1.
        let one = desc(FIRST_RANGE_ID, 1, b"", b"\x03", &[1]);
        assert_eq!(verdict(&one, false, 3, &src, |_| false), Verdict::Keep);
        let src = [desc(FIRST_RANGE_ID, 9, b"", b"", &[1, 2, 3])];
        assert_eq!(verdict(&local, false, 3, &src, |_| false), Verdict::Keep);
    }

    #[test]
    fn pd_700_an_uninitialized_replica_is_judged_by_its_range_only() {
        let mut local = desc(1005, 0, &[0x04], &[0x04], &[]);
        local.generation = 0;
        let src = [desc(1005, 4, b"\x03a", b"\x03m", &[1, 2, 4])];
        assert_eq!(
            verdict(&local, true, 3, &src, |_| false),
            Verdict::Removed { generation: 4 }
        );
        let src = [desc(1005, 4, b"\x03a", b"\x03m", &[1, 2, 3])];
        assert_eq!(verdict(&local, true, 3, &src, |_| false), Verdict::Keep);
        // Unknown to the source: kept (the source may lag behind the range's split).
        assert_eq!(verdict(&local, true, 3, &[], |_| false), Verdict::Keep);
    }
}
