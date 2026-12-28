// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The allocator's decisions (distributed-architecture.md §5; FR-SHD-003, FR-REP-002;
//! PD-672…PD-674): for one range whose lease this node holds, the one replica change to make
//! next, from the range's replicas, every node's liveness status, locality and replica count.
//! Pure: the caller gathers the inputs (`rustegon-engine` `embedded/allocator.rs`) and carries
//! the decision out through the range's membership changes (`raft_replica` `replicas`
//! module), one change at a time.
//!
//! **Order** (the first rule that applies decides):
//! 1. a *learner* left by an interrupted move is removed (the add restarts later, cleanly);
//! 2. *over-replicated* (more voters than `num_replicas`): the worst voter is removed — dead,
//!    then outside the constraints, then suspect, then the one adding the least locality
//!    diversity, then the one on the node with the most replicas; never the leaseholder;
//! 3. *under-replicated*: the best target is added;
//! 4. a *dead* voter, or one outside the constraints, is *replaced*: the best target is added
//!    first (the next pass, now over-replicated, removes the dead one: add-then-remove);
//!
//!    **4b.** *raise locality diversity* (AC-MDC-001, PD-770), with every voter live: a voter
//!    other than the leaseholder moves to the best target when the target's spread against
//!    the voters that stay is higher than the voter's (strictly: every such move raises the
//!    range's diversity, which no rule lowers, so they are finite);
//! 5. *rebalance by replica count*: when the best target holds at least two replicas fewer
//!    than the most loaded voter and either is outside ±`rebalance_threshold` of the mean, a
//!    move from that voter to the target (add, then remove). A voter that is a *lease target*
//!    (at least two leases fewer than the leaseholder: lease balancing will hand it this
//!    range's lease) is never the one moved away, or rule 6's move could be undone before the
//!    lease follows it;
//!
//!    **5b.** *hand the lease over first* (PD-790): when no voter is a lease target (lease
//!    balancing has no move for the range, as in rule 6) and the leaseholder itself is the voter
//!    with two replicas more than the best target (same conditions), it transfers the lease
//!    to the voter with the fewest leases, if that one holds fewer than it; the new
//!    leaseholder's rule 5 then makes the move. Without it a node that leases every range it
//!    could give away keeps its replicas for ever once lease counts are balanced. *Why it
//!    ends*: with fewer leases on the voter the transfer never raises `Σ leases²`, so lease
//!    balancing does not undo it, and the move it opens lowers `Σ replicas²`. *Known limit*:
//!    when no voter holds fewer leases than the leaseholder the rule stays quiet, and a
//!    difference of two replicas can remain (PD-790);
//! 6. *rebalance by lease count* (PD-746, owner's choice (a)): when no voter of the range is a
//!    lease target, so lease balancing (`lease_balance`, which hands a lease only to a voter
//!    two leases behind) has no move for it, and some eligible node holds at least two leases
//!    fewer than the leaseholder, a voter other than the leaseholder moves to the eligible node
//!    with the fewest leases (then the best spread, the fewest replicas, the lowest id), from
//!    the voter with the most replicas that the target does not lower the spread against, and
//!    only if the target holds no more replicas than it; the lease follows by the existing
//!    rule. Lease counts are cluster-wide (`capacity` records), the leaseholder's its own.
//!    *Why it ends*: each such move makes the range's lease transferable, and that transfer
//!    lowers `Σ leases²` by at least 2 (`lease_balance`); while the voter waits for the lease
//!    rule 6 sees a lease target and stays quiet, and rule 5 never moves it away, so moves of
//!    rule 6 are at most as many as lease transfers, and rule 5's moves between them are
//!    finite (replica counts converge).
//!
//! **Targets** are live nodes only (never suspect, dead, draining, decommissioning or short of
//! disk space, ADR-054), not
//! holding a replica of the range, satisfying every constraint; the best maximizes locality
//! diversity against the voters that stay, then has the fewest replicas, then the lowest id.
//!
//! **Never below quorum.** An add is planned only if the voters that are live, plus the new
//! one, are a majority of the configuration after it; a removal only if the live voters that
//! stay are a majority of the configuration after it. The store checks the same against
//! Raft's own view of its followers before it proposes (`propose_replica_change`).
//!
//! Not yet (PD-673): zone configs per database/collection (one cluster-wide `num_replicas`
//! and constraint list), lease preferences, moving replicas off a full disk, QPS/CPU load convergence (leases
//! are balanced by count, `lease_balance`).

use crate::liveness::LivenessStatus;

/// A node as the allocator sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    /// The node.
    pub node_id: u64,
    /// Its liveness status (`None`: no record yet, treated as not live).
    pub status: Option<LivenessStatus>,
    /// Decommissioning or decommissioned (liveness record): receives no replica and its
    /// voters are replaced (FR-OPS-005, PD-701). A drain alone keeps the node's replicas.
    pub leaving: bool,
    /// Short of disk space (`space` record, ADR-054): receives neither replicas nor leases and
    /// keeps the replicas it has.
    pub short_of_space: bool,
    /// Its log syncs slowly (`slow` record, ADR-055): receives no lease; replicas as any node.
    pub slow_disk: bool,
    /// Its locality, ordered tiers (`region=eu`, `zone=a`, …).
    pub locality: Vec<(String, String)>,
    /// Replicas it holds (all ranges), as this node knows.
    pub replicas: usize,
    /// Leases it holds (all ranges), from its capacity record; exact for this node.
    pub leases: usize,
}

impl NodeInfo {
    fn live(&self) -> bool {
        self.status == Some(LivenessStatus::Live)
    }

    fn takes_replicas(&self) -> bool {
        self.live() && !self.leaving && !self.short_of_space
    }
}

/// A constraint on the localities of a range's replicas (`+tier=value` required,
/// `-tier=value` prohibited).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraint {
    /// `true` for required (`+`), `false` for prohibited (`-`).
    pub required: bool,
    /// The tier (`region`).
    pub key: String,
    /// Its value (`eu`).
    pub value: String,
}

impl Constraint {
    /// Parses `+tier=value` or `-tier=value`.
    ///
    /// # Errors
    /// A message naming what is wrong.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || format!("constraint {text:?}: expected +tier=value or -tier=value");
        let (required, rest) = match text.as_bytes().first() {
            Some(b'+') => (true, &text[1..]),
            Some(b'-') => (false, &text[1..]),
            _ => return Err(bad()),
        };
        let (key, value) = rest.split_once('=').ok_or_else(bad)?;
        if key.is_empty() || value.is_empty() {
            return Err(bad());
        }
        Ok(Self {
            required,
            key: key.to_owned(),
            value: value.to_owned(),
        })
    }

    fn holds(&self, node: &NodeInfo) -> bool {
        let has = node
            .locality
            .iter()
            .any(|(k, v)| *k == self.key && *v == self.value);
        has == self.required
    }
}

/// Parses a locality `tier=value,tier=value` (empty: no locality).
///
/// # Errors
/// A message naming what is wrong.
pub fn parse_locality(text: &str) -> Result<Vec<(String, String)>, String> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    text.split(',')
        .map(|tier| {
            let (k, v) = tier
                .trim()
                .split_once('=')
                .ok_or_else(|| format!("locality {text:?}: expected tier=value,…"))?;
            if k.is_empty() || v.is_empty() {
                return Err(format!("locality {text:?}: empty tier or value"));
            }
            Ok((k.to_owned(), v.to_owned()))
        })
        .collect()
}

/// What the allocator works towards.
#[derive(Debug, Clone, PartialEq)]
pub struct AllocatorOptions {
    /// Voters per range (`range.num_replicas`).
    pub num_replicas: usize,
    /// Constraints every replica satisfies (`range.constraints`).
    pub constraints: Vec<Constraint>,
    /// Replica counts converge to the mean ± this fraction (§5: 5 %).
    pub rebalance_threshold: f64,
}

impl Default for AllocatorOptions {
    fn default() -> Self {
        Self {
            num_replicas: 3,
            constraints: Vec::new(),
            rebalance_threshold: 0.05,
        }
    }
}

/// One range as the allocator sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeReplicas {
    /// The range.
    pub range_id: u64,
    /// Nodes of its voters.
    pub voters: Vec<u64>,
    /// Nodes of its learners.
    pub learners: Vec<u64>,
    /// The node holding its lease (the one deciding).
    pub leaseholder: u64,
}

/// The allocator's decision for a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Nothing to do.
    Keep,
    /// Add a voter on the node (learner, catch-up, promotion).
    Add(u64),
    /// Remove the replica on the node.
    Remove(u64),
    /// Move a voter: add on `to`, then remove on `from`.
    Move {
        /// The node losing the replica.
        from: u64,
        /// The node getting it.
        to: u64,
    },
    /// Hand the range's lease to the voter on the node (rule 5b).
    TransferLease(u64),
}

/// Locality diversity of two nodes: the fraction of tiers below their longest common prefix
/// (1 when they share none or have no locality: distinct nodes are diverse already).
fn diversity(a: &NodeInfo, b: &NodeInfo) -> f64 {
    let tiers = a.locality.len().max(b.locality.len());
    if tiers == 0 {
        return 1.0;
    }
    let common = a
        .locality
        .iter()
        .zip(&b.locality)
        .take_while(|(x, y)| x == y)
        .count();
    #[allow(clippy::cast_precision_loss)]
    {
        (tiers - common) as f64 / tiers as f64
    }
}

/// The sum of `node`'s diversity against `others` (higher: better spread).
fn spread(node: &NodeInfo, others: &[&NodeInfo]) -> f64 {
    others
        .iter()
        .filter(|o| o.node_id != node.node_id)
        .map(|o| diversity(node, o))
        .sum()
}

fn majority(n: usize) -> usize {
    n / 2 + 1
}

/// The decision for `range` (module docs). `nodes` lists every member node; a voter missing
/// from it counts as dead.
#[must_use]
// The rules in their order (module docs), each a few lines: kept in one place to be read top
// to bottom.
#[allow(clippy::too_many_lines)]
pub fn plan(range: &RangeReplicas, nodes: &[NodeInfo], options: &AllocatorOptions) -> Decision {
    if let Some(learner) = range.learners.first() {
        return Decision::Remove(*learner);
    }
    let node = |id: u64| nodes.iter().find(|n| n.node_id == id);
    let status = |id: u64| node(id).and_then(|n| n.status);
    let live_voters = range
        .voters
        .iter()
        .filter(|v| node(**v).is_some_and(NodeInfo::live))
        .count();
    let dead = |id: u64| matches!(status(id), Some(LivenessStatus::Dead)) || node(id).is_none();
    let fits = |n: &NodeInfo| options.constraints.iter().all(|c| c.holds(n));
    let misplaced = |id: u64| node(id).is_none_or(|n| !fits(n) || n.leaving);
    let voters_info: Vec<&NodeInfo> = range.voters.iter().filter_map(|v| node(*v)).collect();
    let wanted = options.num_replicas.max(1);

    // Best target against the voters that stay (`staying`).
    let target = |staying: &[&NodeInfo]| -> Option<&NodeInfo> {
        nodes
            .iter()
            .filter(|n| {
                n.takes_replicas()
                    && fits(n)
                    && !range.voters.contains(&n.node_id)
                    && !range.learners.contains(&n.node_id)
            })
            .max_by(|a, b| {
                spread(a, staying)
                    .total_cmp(&spread(b, staying))
                    .then(b.replicas.cmp(&a.replicas))
                    .then(b.node_id.cmp(&a.node_id))
            })
    };
    // An add keeps a live majority: the live voters and the new one.
    let can_add = live_voters + 1 >= majority(range.voters.len() + 1);

    // 2. Over-replicated: the worst voter goes.
    if range.voters.len() > wanted {
        let rank = |id: u64| -> (u8, i64, usize) {
            let class = if dead(id) {
                0
            } else if misplaced(id) {
                1
            } else if status(id) != Some(LivenessStatus::Live) {
                2
            } else {
                3
            };
            // Lower spread first (adds the least diversity), then more replicas first.
            #[allow(clippy::cast_possible_truncation)]
            let spread_key = node(id).map_or(0, |n| (spread(n, &voters_info) * 1000.0) as i64);
            let load = node(id).map_or(usize::MAX, |n| n.replicas);
            (class, spread_key, usize::MAX - load)
        };
        let victim = range
            .voters
            .iter()
            .copied()
            .filter(|v| *v != range.leaseholder)
            .min_by_key(|v| (rank(*v), *v));
        if let Some(victim) = victim {
            let staying_live = range
                .voters
                .iter()
                .filter(|v| **v != victim && node(**v).is_some_and(NodeInfo::live))
                .count();
            if staying_live >= majority(range.voters.len() - 1) {
                return Decision::Remove(victim);
            }
        }
        return Decision::Keep;
    }

    // 3. Under-replicated.
    if range.voters.len() < wanted {
        return match target(&voters_info) {
            Some(t) if can_add => Decision::Add(t.node_id),
            _ => Decision::Keep,
        };
    }

    // 4. Replace a dead or misplaced voter (add first).
    if let Some(bad) = range
        .voters
        .iter()
        .copied()
        .find(|v| *v != range.leaseholder && (dead(*v) || misplaced(*v)))
    {
        let staying: Vec<&NodeInfo> = voters_info
            .iter()
            .copied()
            .filter(|n| n.node_id != bad)
            .collect();
        return match target(&staying) {
            Some(t) if can_add => Decision::Add(t.node_id),
            _ => Decision::Keep,
        };
    }

    // 5. Rebalance by replica count, only with every voter live.
    if live_voters < range.voters.len() {
        return Decision::Keep;
    }
    // 4b. Raise locality diversity (AC-MDC-001, PD-770): a range placed before the localities
    // were known (or by count) keeps two voters in one zone otherwise, as rules 5 and 6 never
    // lower the spread but never raise it either. Each such move strictly raises the range's
    // diversity, which no rule lowers, so these moves are finite.
    for from in voters_info
        .iter()
        .copied()
        .filter(|n| n.node_id != range.leaseholder)
    {
        let staying: Vec<&NodeInfo> = voters_info
            .iter()
            .copied()
            .filter(|n| n.node_id != from.node_id)
            .collect();
        if let Some(to) = target(&staying)
            && spread(to, &staying) > spread(from, &staying) + 1e-9
        {
            return Decision::Move {
                from: from.node_id,
                to: to.node_id,
            };
        }
    }
    let eligible: Vec<&NodeInfo> = nodes
        .iter()
        .filter(|n| n.takes_replicas() && fits(n))
        .collect();
    if eligible.is_empty() {
        return Decision::Keep;
    }
    #[allow(clippy::cast_precision_loss)]
    let mean = eligible.iter().map(|n| n.replicas).sum::<usize>() as f64 / eligible.len() as f64;
    let moves_by_count = |from: &NodeInfo, to: &NodeInfo, staying: &[&NodeInfo]| {
        #[allow(clippy::cast_precision_loss)]
        let outside = from.replicas as f64 > mean * (1.0 + options.rebalance_threshold)
            || (to.replicas as f64) < mean * (1.0 - options.rebalance_threshold);
        // Never trade diversity for count.
        let keeps_spread = spread(to, staying) >= spread(from, staying);
        to.replicas + 2 <= from.replicas && outside && keeps_spread
    };
    let holder_leases = node(range.leaseholder).map_or(0, |n| n.leases);
    let lease_target = |n: &NodeInfo| n.leases + 2 <= holder_leases && !n.slow_disk;
    if let Some(from) = voters_info
        .iter()
        .copied()
        .filter(|n| n.node_id != range.leaseholder && !lease_target(n))
        .max_by(|a, b| a.replicas.cmp(&b.replicas).then(b.node_id.cmp(&a.node_id)))
    {
        let staying: Vec<&NodeInfo> = voters_info
            .iter()
            .copied()
            .filter(|n| n.node_id != from.node_id)
            .collect();
        if let Some(to) = target(&staying)
            && moves_by_count(from, to, &staying)
        {
            return Decision::Move {
                from: from.node_id,
                to: to.node_id,
            };
        }
    }

    // Rules 5b and 6 only when lease balancing has no move for this range.
    if voters_info
        .iter()
        .any(|n| n.node_id != range.leaseholder && lease_target(n))
    {
        return Decision::Keep;
    }

    // 5b. The leaseholder is the one to move away: its lease goes first.
    if let Some(holder) = node(range.leaseholder) {
        let staying: Vec<&NodeInfo> = voters_info
            .iter()
            .copied()
            .filter(|n| n.node_id != holder.node_id)
            .collect();
        let heir = staying
            .iter()
            .filter(|n| n.leases < holder.leases && !n.short_of_space && !n.slow_disk)
            .min_by_key(|n| (n.leases, n.node_id));
        if let (Some(to), Some(heir)) = (target(&staying), heir)
            && moves_by_count(holder, to, &staying)
        {
            return Decision::TransferLease(heir.node_id);
        }
    }

    // 6. Rebalance by lease count.
    let Some(to) = nodes
        .iter()
        .filter(|n| {
            n.takes_replicas()
                && fits(n)
                && lease_target(n)
                && !range.voters.contains(&n.node_id)
                && !range.learners.contains(&n.node_id)
        })
        .min_by(|a, b| {
            a.leases
                .cmp(&b.leases)
                .then(spread(b, &voters_info).total_cmp(&spread(a, &voters_info)))
                .then(a.replicas.cmp(&b.replicas))
                .then(a.node_id.cmp(&b.node_id))
        })
    else {
        return Decision::Keep;
    };
    let from = voters_info
        .iter()
        .copied()
        .filter(|f| {
            if f.node_id == range.leaseholder || to.replicas > f.replicas {
                return false;
            }
            let staying: Vec<&NodeInfo> = voters_info
                .iter()
                .copied()
                .filter(|n| n.node_id != f.node_id)
                .collect();
            spread(to, &staying) >= spread(f, &staying)
        })
        .max_by(|a, b| a.replicas.cmp(&b.replicas).then(b.node_id.cmp(&a.node_id)));
    match from {
        Some(from) => Decision::Move {
            from: from.node_id,
            to: to.node_id,
        },
        None => Decision::Keep,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use proptest::prelude::*;

    use super::*;

    fn node(id: u64, status: LivenessStatus, replicas: usize, zone: &str) -> NodeInfo {
        NodeInfo {
            leases: 0,
            node_id: id,
            status: Some(status),
            leaving: false,
            short_of_space: false,
            slow_disk: false,
            locality: vec![("zone".into(), zone.into())],
            replicas,
        }
    }

    fn range(voters: &[u64], leaseholder: u64) -> RangeReplicas {
        RangeReplicas {
            range_id: 7,
            voters: voters.to_vec(),
            learners: Vec::new(),
            leaseholder,
        }
    }

    use LivenessStatus::{Dead, Live, Suspect};

    #[test]
    fn fr_shd_003_over_replicated_removes_one_but_never_the_leaseholder() {
        let nodes: Vec<NodeInfo> = (1..=4).map(|i| node(i, Live, 4, "a")).collect();
        let d = plan(
            &range(&[1, 2, 3, 4], 4),
            &nodes,
            &AllocatorOptions::default(),
        );
        assert!(matches!(d, Decision::Remove(v) if v != 4), "{d:?}");
    }

    #[test]
    fn fr_shd_003_under_replicated_adds_on_the_most_diverse_least_loaded_node() {
        let nodes = vec![
            node(1, Live, 5, "a"),
            node(2, Live, 5, "b"),
            node(3, Live, 1, "a"),
            node(4, Live, 3, "c"),
        ];
        // Zone c is new for the range: diversity beats the lower count of node 3.
        let d = plan(&range(&[1, 2], 1), &nodes, &AllocatorOptions::default());
        assert_eq!(d, Decision::Add(4));
    }

    #[test]
    fn fr_rep_002_never_places_on_suspect_or_dead_nodes() {
        let nodes = vec![
            node(1, Live, 3, "a"),
            node(2, Live, 3, "b"),
            node(3, Suspect, 0, "c"),
            node(4, Dead, 0, "d"),
        ];
        let d = plan(&range(&[1, 2], 1), &nodes, &AllocatorOptions::default());
        assert_eq!(d, Decision::Keep);
    }

    /// NFR-REL-004, ADR-054 point 3: neither a replica nor a lease goes to a node short of
    /// disk space, and its own replicas stay.
    #[test]
    fn nfr_rel_004_nothing_is_placed_on_a_node_short_of_space() {
        let mut nodes = vec![
            node(1, Live, 9, "a"),
            node(2, Live, 9, "b"),
            node(3, Live, 9, "c"),
            node(4, Live, 0, "d"),
        ];
        let options = AllocatorOptions::default();
        let (two, three) = (range(&[1, 2], 1), range(&[1, 2, 3], 1));
        assert_eq!(plan(&two, &nodes, &options), Decision::Add(4));
        assert_ne!(plan(&three, &nodes, &options), Decision::Keep);
        nodes[3].short_of_space = true;
        assert_eq!(plan(&two, &nodes, &options), Decision::Add(3));
        assert_eq!(plan(&three, &nodes, &options), Decision::Keep);
        nodes[3].short_of_space = false;
        nodes[2].short_of_space = true;
        let (d, stays) = (plan(&three, &nodes, &options), 3);
        assert!(!matches!(d, Decision::Remove(_)), "{d:?} drops {stays}");
    }

    /// TC-CHAOS-009, ADR-055 points 3 and 4: no lease goes to a node with a slow disk and no
    /// replica is moved to it to take one; a missing replica is still placed there.
    #[test]
    fn tc_chaos_009_a_slow_node_takes_replicas_but_no_lease() {
        let options = AllocatorOptions::default();
        // Rule 6 would move a replica to node 4 so that it can take leases.
        let mut nodes: Vec<NodeInfo> = (1..=4).map(|i| node(i, Live, 3, "a")).collect();
        for n in &mut nodes[..3] {
            n.leases = 4;
        }
        let three = range(&[1, 2, 3], 1);
        let to_four = |d: &Decision| matches!(d, Decision::Move { to: 4, .. });
        assert!(to_four(&plan(&three, &nodes, &options)));
        nodes[3].slow_disk = true;
        assert_eq!(plan(&three, &nodes, &options), Decision::Keep);
        let two = range(&[1, 2], 1);
        nodes[2].slow_disk = true;
        assert!(matches!(plan(&two, &nodes, &options), Decision::Add(_)));

        // Rule 5b hands the lease to the voter with the fewest, but not to a slow one.
        let mut nodes: Vec<NodeInfo> = (1..=4).map(|i| node(i, Live, 1, "a")).collect();
        (nodes[0].replicas, nodes[3].replicas) = (12, 0);
        for (n, leases) in nodes.iter_mut().zip([3, 2, 2, 3]) {
            n.leases = leases;
        }
        assert_eq!(plan(&three, &nodes, &options), Decision::TransferLease(2));
        nodes[1].slow_disk = true;
        assert_eq!(plan(&three, &nodes, &options), Decision::TransferLease(3));
        nodes[2].slow_disk = true;
        assert_eq!(plan(&three, &nodes, &options), Decision::Keep);
    }

    #[test]
    fn fr_rep_002_dead_voter_is_replaced_add_then_remove() {
        let mut nodes = vec![
            node(1, Live, 3, "a"),
            node(2, Live, 3, "b"),
            node(3, Dead, 3, "c"),
            node(4, Live, 0, "d"),
        ];
        let d = plan(&range(&[1, 2, 3], 1), &nodes, &AllocatorOptions::default());
        assert_eq!(d, Decision::Add(4));
        nodes[3].replicas = 1;
        let d = plan(
            &range(&[1, 2, 3, 4], 1),
            &nodes,
            &AllocatorOptions::default(),
        );
        assert_eq!(d, Decision::Remove(3));
    }

    #[test]
    fn fr_rep_002_suspect_voter_is_kept_until_dead() {
        let nodes = vec![
            node(1, Live, 3, "a"),
            node(2, Live, 3, "b"),
            node(3, Suspect, 3, "c"),
            node(4, Live, 0, "d"),
        ];
        let d = plan(&range(&[1, 2, 3], 1), &nodes, &AllocatorOptions::default());
        assert_eq!(d, Decision::Keep);
    }

    #[test]
    fn fr_shd_003_without_a_live_majority_nothing_changes() {
        let nodes = vec![
            node(1, Live, 3, "a"),
            node(2, Dead, 3, "b"),
            node(3, Dead, 3, "c"),
            node(4, Live, 0, "d"),
        ];
        let d = plan(&range(&[1, 2, 3], 1), &nodes, &AllocatorOptions::default());
        assert_eq!(d, Decision::Keep, "1 live of 3: an add would need 3 of 4");
    }

    #[test]
    fn fr_shd_003_constraints_exclude_targets_and_replace_misplaced_voters() {
        let options = AllocatorOptions {
            constraints: vec![Constraint::parse("-zone=c").unwrap()],
            ..AllocatorOptions::default()
        };
        let nodes = vec![
            node(1, Live, 3, "a"),
            node(2, Live, 3, "b"),
            node(3, Live, 3, "c"),
            node(4, Live, 3, "d"),
        ];
        assert_eq!(
            plan(&range(&[1, 2, 3], 1), &nodes, &options),
            Decision::Add(4)
        );
        assert_eq!(
            plan(&range(&[1, 2, 3, 4], 1), &nodes, &options),
            Decision::Remove(3)
        );
        assert_eq!(
            plan(&range(&[1, 2], 1), &nodes[..3], &options),
            Decision::Keep
        );
        assert!(Constraint::parse("zone=c").is_err());
        assert!(Constraint::parse("+zone").is_err());
        assert_eq!(
            parse_locality("region=eu, zone=a").unwrap(),
            vec![("region".into(), "eu".into()), ("zone".into(), "a".into())]
        );
    }

    #[test]
    fn fr_shd_003_rebalances_by_count_and_leftover_learners_go_first() {
        let nodes = vec![
            node(1, Live, 10, "a"),
            node(2, Live, 10, "a"),
            node(3, Live, 10, "a"),
            node(4, Live, 0, "a"),
        ];
        let d = plan(&range(&[1, 2, 3], 1), &nodes, &AllocatorOptions::default());
        assert!(
            matches!(d, Decision::Move { to: 4, from } if from != 1),
            "{d:?}"
        );
        let mut r = range(&[1, 2, 3], 1);
        r.learners = vec![4];
        assert_eq!(
            plan(&r, &nodes, &AllocatorOptions::default()),
            Decision::Remove(4)
        );
        // Balanced: nothing moves.
        let even: Vec<NodeInfo> = (1..=4).map(|i| node(i, Live, 3, "a")).collect();
        assert_eq!(
            plan(&range(&[1, 2, 3], 1), &even, &AllocatorOptions::default()),
            Decision::Keep
        );
    }

    /// AC-MDC-001 (PD-770): two voters in one zone with a live node in a zone the range lacks:
    /// one of them moves there, whatever the counts; a range already spread over every zone
    /// stays, and so does one that no node could spread further.
    #[test]
    fn tc_mdc_001_a_voter_moves_to_a_missing_zone() {
        let nodes = vec![
            node(1, Live, 3, "a"),
            node(2, Live, 3, "a"),
            node(3, Live, 3, "b"),
            node(4, Live, 3, "b"),
            node(5, Live, 3, "c"),
            node(6, Live, 3, "c"),
        ];
        let d = plan(&range(&[1, 2, 3], 1), &nodes, &AllocatorOptions::default());
        assert!(matches!(d, Decision::Move { from: 2, to: 5 | 6 }), "{d:?}");
        assert_eq!(
            plan(&range(&[1, 3, 5], 1), &nodes, &AllocatorOptions::default()),
            Decision::Keep
        );
        let two_zones: Vec<NodeInfo> = nodes.iter().take(4).cloned().collect();
        assert_eq!(
            plan(
                &range(&[1, 2, 3], 1),
                &two_zones,
                &AllocatorOptions::default()
            ),
            Decision::Keep
        );
    }

    fn status() -> impl Strategy<Value = LivenessStatus> {
        prop_oneof![Just(Live), Just(Suspect), Just(Dead)]
    }

    proptest! {
        /// Whatever the cluster: a decision never targets a non-live node, never removes the
        /// leaseholder, and leaves a live majority in the configuration after the change.
        #[test]
        fn fr_shd_003_decisions_keep_quorum_and_live_targets(
            statuses in proptest::collection::vec(status(), 3..8),
            counts in proptest::collection::vec(0usize..20, 8),
            zones in proptest::collection::vec(0u8..3, 8),
            voter_mask in 1u8..=255,
            rf in 1usize..6,
        ) {
            let nodes: Vec<NodeInfo> = statuses.iter().enumerate().map(|(i, s)| {
                node(i as u64 + 1, *s, counts[i], &zones[i].to_string())
            }).collect();
            let mut voters: Vec<u64> = (0..nodes.len()).filter(|i| voter_mask & (1 << i) != 0)
                .map(|i| i as u64 + 1).collect();
            if voters.is_empty() { voters.push(1); }
            let leaseholder = voters[0];
            let options = AllocatorOptions { num_replicas: rf, ..AllocatorOptions::default() };
            let live = |id: u64| nodes[usize::try_from(id - 1).unwrap()].status == Some(Live);
            let check_after = |after: &[u64]| {
                let up = after.iter().filter(|v| live(**v)).count();
                up >= majority(after.len())
            };
            match plan(&range(&voters, leaseholder), &nodes, &options) {
                Decision::Keep => {}
                Decision::Add(t) => {
                    prop_assert!(live(t));
                    prop_assert!(!voters.contains(&t));
                    let mut after = voters.clone();
                    after.push(t);
                    prop_assert!(check_after(&after));
                }
                Decision::Remove(v) => {
                    prop_assert!(v != leaseholder);
                    let after: Vec<u64> = voters.iter().copied().filter(|x| *x != v).collect();
                    prop_assert!(check_after(&after));
                }
                Decision::TransferLease(t) => {
                    prop_assert!(live(t) && t != leaseholder && voters.contains(&t));
                }
                Decision::Move { from, to } => {
                    prop_assert!(live(to) && from != leaseholder);
                    let mut after = voters.clone();
                    after.push(to);
                    prop_assert!(check_after(&after));
                    after.retain(|x| *x != from);
                    prop_assert!(check_after(&after));
                }
            }
        }
    }

    /// A cluster for the convergence tests: every range's voters and leaseholder.
    #[derive(Debug, Clone)]
    struct Model {
        nodes: Vec<u64>,
        ranges: Vec<(Vec<u64>, u64)>,
    }

    impl Model {
        fn infos(&self) -> Vec<NodeInfo> {
            self.nodes
                .iter()
                .map(|&id| NodeInfo {
                    node_id: id,
                    status: Some(Live),
                    leaving: false,
                    short_of_space: false,
                    slow_disk: false,
                    locality: Vec::new(),
                    replicas: self.ranges.iter().filter(|(v, _)| v.contains(&id)).count(),
                    leases: self.ranges.iter().filter(|(_, h)| *h == id).count(),
                })
                .collect()
        }

        fn leases(&self) -> Vec<usize> {
            self.infos().iter().map(|n| n.leases).collect()
        }

        fn replicas(&self) -> Vec<usize> {
            self.infos().iter().map(|n| n.replicas).collect()
        }

        /// One allocator decision (the first range that has one), carried out at once.
        fn allocate(&mut self) -> Option<Decision> {
            let infos = self.infos();
            for (i, (voters, holder)) in self.ranges.iter().enumerate() {
                if voters.len() == self.nodes.len() {
                    continue; // range 1 (PD-672)
                }
                let range = RangeReplicas {
                    range_id: i as u64,
                    voters: voters.clone(),
                    learners: Vec::new(),
                    leaseholder: *holder,
                };
                let d = plan(&range, &infos, &AllocatorOptions::default());
                if let Decision::Move { from, to } = d {
                    assert_ne!(from, *holder, "the leaseholder moved");
                    let voters = &mut self.ranges[i].0;
                    voters.retain(|v| *v != from);
                    voters.push(to);
                    return Some(d);
                }
                if let Decision::TransferLease(to) = d {
                    assert!(voters.contains(&to) && to != *holder, "{d:?}");
                    self.ranges[i].1 = to;
                    return Some(d);
                }
                assert_eq!(d, Decision::Keep, "range {i}");
            }
            None
        }

        /// One lease transfer of `lease_balance` (every node's view global, every voter ready).
        fn balance(&mut self) -> bool {
            let view: Vec<crate::lease_balance::RangeLeases> = self
                .ranges
                .iter()
                .enumerate()
                .map(|(i, (voters, holder))| crate::lease_balance::RangeLeases {
                    range_id: i as u64,
                    holder: Some(*holder),
                    voters: voters.clone(),
                    ready_targets: voters.iter().copied().filter(|v| v != holder).collect(),
                })
                .collect();
            for &me in &self.nodes {
                let mine: Vec<_> = view
                    .iter()
                    .map(|r| crate::lease_balance::RangeLeases {
                        ready_targets: if r.holder == Some(me) {
                            r.ready_targets.clone()
                        } else {
                            Vec::new()
                        },
                        ..r.clone()
                    })
                    .collect();
                if let Some((range, to)) = crate::lease_balance::plan(me, &mine) {
                    self.ranges[usize::try_from(range).unwrap()].1 = to;
                    return true;
                }
            }
            false
        }

        /// Lease balancing first, the allocator when it has nothing: until neither moves.
        /// Returns the number of replica moves.
        fn settle(&mut self) -> usize {
            let mut moves = 0;
            for _ in 0..10_000 {
                if self.balance() {
                    continue;
                }
                if self.allocate().is_some() {
                    moves += 1;
                    continue;
                }
                return moves;
            }
            panic!("no fixpoint: {self:?}");
        }
    }

    /// PD-746 as measured (five nodes, RF 3, fifteen ranges, leases stuck at {4,3,4,2,2}: the
    /// ranges of nodes 1 and 3 have no voter on nodes 4 or 5): rule 6 moves voters toward the
    /// nodes with the fewest leases until lease counts differ by at most one.
    #[test]
    fn pd_746_lease_counts_stuck_at_rf3_on_five_nodes_converge() {
        let mut ranges = Vec::new();
        // Nodes 1 and 3 hold four leases each over voters {1,2,3}; node 2 three over {1,2,3};
        // nodes 4 and 5 two each over ranges spread to them.
        for holder in [1, 1, 1, 1, 3, 3, 3, 3, 2, 2, 2] {
            ranges.push((vec![1, 2, 3], holder));
        }
        for (voters, holder) in [
            (vec![4, 5, 1], 4),
            (vec![4, 5, 2], 4),
            (vec![5, 4, 3], 5),
            (vec![5, 4, 1], 5),
        ] {
            ranges.push((voters, holder));
        }
        let mut m = Model {
            nodes: vec![1, 2, 3, 4, 5],
            ranges,
        };
        assert_eq!(m.leases(), [4, 3, 4, 2, 2]);
        assert!(!m.balance(), "lease balancing alone is stuck (PD-746)");
        let moves = m.settle();
        let leases = m.leases();
        assert!(moves > 0);
        assert!(
            leases.iter().max().unwrap() - leases.iter().min().unwrap() <= 1,
            "{leases:?}"
        );
        assert!(leases.iter().all(|&n| n == 3), "{leases:?}");
    }

    /// The placement `tc_shd_005` was stuck at on 2026-12-21 (`gate-live-1.log`, replayed from
    /// the nodes' logs): node 5 holds two replicas more than node 3, but leases both ranges it
    /// could give to it, and the leases {2,2,2,2,3} are balanced (AC-SHD-001, PD-790).
    #[test]
    fn pd_790_a_leaseholder_with_too_many_replicas_hands_its_lease_over_and_moves() {
        let mut m = Model {
            nodes: vec![1, 2, 3, 4, 5],
            ranges: vec![
                (vec![1, 2, 3, 4, 5], 5), // range 1: on every node, never moved
                (vec![1, 2, 5], 5),
                (vec![2, 3, 5], 2),
                (vec![2, 3, 5], 2),
                (vec![3, 4, 5], 3),
                (vec![1, 3, 5], 1),
                (vec![1, 2, 4], 1),
                (vec![1, 4, 5], 5),
                (vec![1, 2, 4], 4),
                (vec![3, 4, 5], 3),
                (vec![1, 2, 4], 4),
            ],
        };
        assert_eq!(m.replicas(), [7, 7, 6, 7, 8]);
        assert!(!m.balance(), "lease balancing has nothing to do");
        m.settle();
        assert_eq!(m.replicas(), [7, 7, 7, 7, 7], "{m:?}");
    }

    /// Rule 5 never moves away a voter that is a lease target (it would undo rule 6's move
    /// before the lease follows it).
    #[test]
    fn pd_746_replica_rebalancing_keeps_a_lease_target_voter() {
        let mut nodes: Vec<NodeInfo> = (1..=5).map(|i| node(i, Live, 6, "a")).collect();
        nodes[0].leases = 5; // the leaseholder
        nodes[1].replicas = 12; // most loaded voter, but a lease target
        nodes[1].leases = 1;
        nodes[2].leases = 4;
        let d = plan(&range(&[1, 2, 3], 1), &nodes, &AllocatorOptions::default());
        assert_eq!(d, Decision::Keep, "a lease target is not moved away: {d:?}");
    }

    proptest! {
        /// Random placements of RF-3 ranges over four to seven nodes: alternating lease
        /// balancing and the allocator reaches a fixpoint where lease counts differ by at most
        /// one (PD-746, AC-MM-003).
        #[test]
        fn pd_746_any_placement_settles_with_lease_counts_within_one(
            n in 4usize..=7,
            picks in proptest::collection::vec((0u64..1000, 0usize..3), 6..24),
        ) {
            let nodes: Vec<u64> = (1..=n as u64).collect();
            let ranges: Vec<(Vec<u64>, u64)> = picks
                .iter()
                .map(|(seed, h)| {
                    // Three distinct nodes drawn without replacement.
                    let mut pool: Vec<u64> = (1..=n as u64).collect();
                    let mut voters: Vec<u64> = Vec::new();
                    let mut x = *seed;
                    for _ in 0..3 {
                        let i = usize::try_from(x % pool.len() as u64).unwrap();
                        voters.push(pool.remove(i));
                        x /= 7;
                    }
                    let holder = voters[*h];
                    (voters, holder)
                })
                .collect();
            let mut m = Model { nodes, ranges };
            m.settle();
            let leases = m.leases();
            prop_assert!(
                leases.iter().max().unwrap() - leases.iter().min().unwrap() <= 1,
                "{leases:?} {m:?}"
            );
            // Replica counts too (PD-790), but for rule 5b's known limit: a node two replicas
            // above another leases every range it could give it, and no voter of those ranges
            // holds fewer leases than it.
            let replicas = m.replicas();
            for (over, under) in (0..n).flat_map(|a| (0..n).map(move |b| (a, b))) {
                if replicas[over] < replicas[under] + 2 {
                    continue;
                }
                let (over_id, under_id) = (m.nodes[over], m.nodes[under]);
                for (voters, holder) in &m.ranges {
                    if !voters.contains(&over_id) || voters.contains(&under_id) {
                        continue;
                    }
                    prop_assert_eq!(*holder, over_id, "{:?} {:?}", replicas, m);
                    let fewer = voters.iter().any(|v| {
                        leases[usize::try_from(*v - 1).unwrap()] < leases[over]
                    });
                    prop_assert!(!fewer, "{replicas:?} {m:?}");
                }
            }
        }
    }
}
