// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Lease balancing (FR-MM-002, AC-MM-003, TC-MM-008; distributed-architecture.md §5 "Lease
//! transfers are cheap and used first for load balancing", §6.1; replication.md §4 "Lease
//! balancing"; PD-520, PD-521).
//!
//! Every node runs the same planner over **its own view** of the cluster's leases: the lease
//! in force of every range it holds a replica of, as its replica applied it (the lease is
//! replicated state, so every replica knows the holder without asking anyone), and, for the
//! ranges whose lease it holds, which voters are ready to take it. The planner proposes at most
//! one transfer per round, from this node only: a node never moves another node's lease, so
//! the only lease it gives away is one it holds and serves, which is the only case where a
//! transfer is safe (replication.md §4 "Transfer").
//!
//! **Rule.** With `n(x)` the number of valid leases node `x` holds, this node (`me`) hands one
//! of its leases to a ready voter `t` of that range when `n(t) + 2 <= n(me)`; among the
//! candidates it picks the least loaded target, then the lowest node id, then the lowest range
//! id (deterministic, so a simulation replays it).
//!
//! **Why it converges.** A transfer from `me` to `t` with `n(t) + 2 <= n(me)` lowers the sum of
//! squares `Σ n(x)²` by `2 (n(me) − n(t) − 1) >= 2`; the sum is a non-negative integer, so after
//! finitely many transfers no node has a candidate. Then every node holding a lease of a range
//! has no voter of that range two leases behind it: with every node a voter of every range (the
//! static placement, replication.md §2), lease counts differ by at most one, i.e. every count is
//! `⌊mean⌋` or `⌈mean⌉` (AC-MM-003's mean ± 20 % once the mean is at least 5, or divisible).
//! The views of two nodes may disagree for a while (a replica behind on a range's log), so two
//! nodes may push to the same target in one round; the next round sees the result and the
//! argument above applies from there. A view never makes a transfer unsafe, only suboptimal.
//!
//! **What stays out.** Load (QPS, CPU) and lease preferences (zone configs) come with the
//! allocator (wave 4); so does balancing when not every node holds every range.

use std::collections::BTreeMap;

/// One range of a node's view (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeLeases {
    /// The range.
    pub range_id: u64,
    /// The node holding the range's lease in force, if it is still valid by this node's
    /// clock; `None` for a range without a lease or with an expired one.
    pub holder: Option<u64>,
    /// The voters of the range's configuration as this replica applied it: every node that
    /// could hold the lease is counted, with zero leases if it holds none.
    pub voters: Vec<u64>,
    /// When this node holds and serves the lease and could transfer it now: the voters ready
    /// to take it (caught up with the leader and heard from recently). Empty otherwise.
    pub ready_targets: Vec<u64>,
}

/// The number of valid leases of every voter of any range in `view` (zero for a voter that
/// holds none).
#[must_use]
pub fn lease_counts(view: &[RangeLeases]) -> BTreeMap<u64, usize> {
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for range in view {
        for voter in &range.voters {
            counts.entry(*voter).or_default();
        }
    }
    for holder in view.iter().filter_map(|r| r.holder) {
        *counts.entry(holder).or_default() += 1;
    }
    counts
}

/// The transfer node `me` should make now, as `(range id, target node)` (module docs, "Rule");
/// `None` when the leases it holds are balanced against every ready target.
#[must_use]
pub fn plan(me: u64, view: &[RangeLeases]) -> Option<(u64, u64)> {
    plan_excluding(me, view, &[])
}

/// [`plan`] with the nodes `excluded` never chosen as targets: draining or decommissioning
/// nodes (FR-OPS-005, PD-701), which refuse new leases.
#[must_use]
pub fn plan_excluding(me: u64, view: &[RangeLeases], excluded: &[u64]) -> Option<(u64, u64)> {
    plan_with(me, view, excluded, &BTreeMap::new())
}

/// [`plan_excluding`] with `known`, cluster-wide lease counts of other nodes (their capacity
/// records, PD-749): a node's view only shows the leases of the ranges it holds a replica of,
/// so it undercounts the others and could hand a lease to a node that holds as many already
/// (PD-746: a balanced {3,3,3,3,3} moved to {2,4,3,3,3}). Another node's count is the larger of
/// the two; this node's own comes from its view, which holds every range it leases.
#[must_use]
pub fn plan_with(
    me: u64,
    view: &[RangeLeases],
    excluded: &[u64],
    known: &BTreeMap<u64, usize>,
) -> Option<(u64, u64)> {
    let mut counts = lease_counts(view);
    for (&node, &n) in known {
        if node != me {
            let c = counts.entry(node).or_default();
            *c = (*c).max(n);
        }
    }
    let mine = counts.get(&me).copied().unwrap_or(0);
    view.iter()
        .filter(|r| r.holder == Some(me))
        .flat_map(|r| {
            r.ready_targets
                .iter()
                .filter(|t| **t != me && !excluded.contains(t))
                .map(move |t| (r.range_id, *t))
        })
        .filter_map(|(range_id, target)| {
            let theirs = counts.get(&target).copied().unwrap_or(0);
            (theirs.saturating_add(2) <= mine).then_some((theirs, target, range_id))
        })
        .min()
        .map(|(_, target, range_id)| (range_id, target))
}

/// The transfers a **draining** node `me` makes now (FR-OPS-005, AC-OPS-005, PD-701): every
/// lease it holds and can hand over goes to a ready voter outside `excluded`, the least loaded
/// first (counting the transfers already planned), then the lowest node id. Ranges without
/// such a target keep their lease until a later round (no ready voter, or every other voter
/// draining).
#[must_use]
pub fn drain_plan(me: u64, view: &[RangeLeases], excluded: &[u64]) -> Vec<(u64, u64)> {
    let mut counts = lease_counts(view);
    let mut out = Vec::new();
    for r in view.iter().filter(|r| r.holder == Some(me)) {
        let target = r
            .ready_targets
            .iter()
            .copied()
            .filter(|t| *t != me && !excluded.contains(t))
            .min_by_key(|t| (counts.get(t).copied().unwrap_or(0), *t));
        if let Some(t) = target {
            *counts.entry(t).or_default() += 1;
            out.push((r.range_id, t));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(range_id: u64, holder: Option<u64>, me: u64) -> RangeLeases {
        let voters = vec![1, 2, 3];
        RangeLeases {
            range_id,
            holder,
            ready_targets: if holder == Some(me) {
                voters.iter().copied().filter(|v| *v != me).collect()
            } else {
                Vec::new()
            },
            voters,
        }
    }

    /// Runs every node's planner in turn, applying each transfer to the shared view, until no
    /// node plans one; returns the counts and the number of transfers.
    fn settle(holders: &mut [Option<u64>]) -> (BTreeMap<u64, usize>, usize) {
        let mut transfers = 0;
        loop {
            let mut moved = false;
            for me in 1..=3 {
                let view: Vec<RangeLeases> = (1u64..)
                    .zip(holders.iter())
                    .map(|(id, h)| range(id, *h, me))
                    .collect();
                if let Some((range_id, to)) = plan(me, &view) {
                    let slot = usize::try_from(range_id - 1).unwrap_or(usize::MAX);
                    holders[slot] = Some(to);
                    transfers += 1;
                    moved = true;
                }
            }
            if !moved {
                let view: Vec<RangeLeases> = (1u64..)
                    .zip(holders.iter())
                    .map(|(id, h)| range(id, *h, 1))
                    .collect();
                return (lease_counts(&view), transfers);
            }
            assert!(transfers < 1000, "the planner does not converge");
        }
    }

    #[test]
    fn tc_mm_008_planner_spreads_every_lease_of_one_node() {
        let mut holders = vec![Some(1); 12];
        let (counts, transfers) = settle(&mut holders);
        assert_eq!(counts.values().copied().collect::<Vec<_>>(), vec![4, 4, 4]);
        // The fewest moves possible: 8 leases had to leave node 1.
        assert_eq!(transfers, 8);
    }

    #[test]
    fn tc_mm_008_planner_leaves_counts_within_one_and_never_moves_a_balanced_view() {
        for n in 1..=20 {
            let mut holders = vec![Some(2); n];
            let (counts, _) = settle(&mut holders);
            let (min, max) = (
                counts.values().min().copied().unwrap_or(0),
                counts.values().max().copied().unwrap_or(0),
            );
            assert!(max - min <= 1, "{n} ranges: {counts:?}");
            // Settled: nobody plans anything more.
            for me in 1..=3 {
                let view: Vec<RangeLeases> = (1u64..)
                    .zip(holders.iter())
                    .map(|(id, h)| range(id, *h, me))
                    .collect();
                assert_eq!(plan(me, &view), None);
            }
        }
    }

    #[test]
    fn tc_mm_008_planner_moves_only_leases_this_node_holds_to_ready_targets() {
        // Node 2 holds everything but nobody is ready: nothing moves.
        let mut view: Vec<RangeLeases> = (1..=6).map(|id| range(id, Some(2), 2)).collect();
        for r in &mut view {
            r.ready_targets.clear();
        }
        assert_eq!(plan(2, &view), None);
        // Node 1 holds nothing: it never plans, however unbalanced the others are.
        let view: Vec<RangeLeases> = (1..=6).map(|id| range(id, Some(2), 1)).collect();
        assert_eq!(plan(1, &view), None);
        // Only node 3 is ready for range 4: that is the move.
        let mut view: Vec<RangeLeases> = (1..=6).map(|id| range(id, Some(2), 2)).collect();
        for r in &mut view {
            r.ready_targets = if r.range_id == 4 { vec![3] } else { Vec::new() };
        }
        assert_eq!(plan(2, &view), Some((4, 3)));
    }

    #[test]
    fn tc_mm_008_planner_counts_expired_leases_for_nobody() {
        // Two ranges without a valid lease, one held by node 1: a difference of one, no move.
        let view = vec![range(1, None, 1), range(2, None, 1), range(3, Some(1), 1)];
        assert_eq!(lease_counts(&view).get(&1), Some(&1));
        assert_eq!(plan(1, &view), None);
    }

    #[test]
    fn pd_701_drain_moves_every_lease_away_from_excluded_nodes() {
        let view: Vec<RangeLeases> = (1..=4).map(|id| range(id, Some(1), 1)).collect();
        let moves = drain_plan(1, &view, &[1, 3]);
        assert_eq!(moves.len(), 4);
        assert!(moves.iter().all(|(_, t)| *t == 2), "{moves:?}");
        let moves = drain_plan(1, &view, &[1]);
        let to2 = moves.iter().filter(|(_, t)| *t == 2).count();
        assert_eq!(
            (moves.len(), to2),
            (4, 2),
            "spread over the targets: {moves:?}"
        );
        // Every other voter excluded: nothing moves (the lease stays where it is served).
        assert_eq!(drain_plan(1, &view, &[1, 2, 3]), Vec::new());
        // Balancing never targets an excluded node.
        let mut view = view;
        view.push(range(5, Some(1), 1));
        assert_eq!(plan_excluding(1, &view, &[2, 3]), None);
        assert!(plan_excluding(1, &view, &[2]).is_some_and(|(_, t)| t == 3));
    }

    /// PD-746: a view that undercounts the target (it sees one of its three leases) would hand
    /// it a lease at a balanced state; its capacity record prevents it.
    #[test]
    fn pd_746_known_counts_prevent_a_transfer_the_partial_view_would_make() {
        let view = vec![
            range(1, Some(1), 1),
            range(2, Some(1), 1),
            range(3, Some(1), 1),
            range(4, Some(2), 1),
        ];
        assert!(
            plan(1, &view).is_some(),
            "the view alone undercounts node 2"
        );
        let known: BTreeMap<u64, usize> = [(2, 3), (3, 3)].into_iter().collect();
        assert_eq!(plan_with(1, &view, &[], &known), None);
    }
}
