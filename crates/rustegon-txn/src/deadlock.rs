// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Distributed deadlock detection by in-memory push probes (transaction-management.md §5.2,
//! §13.4; PD-448 (a), PD-560…PD-563; FR-TXN-008, TC-TXN-006, AC-TXN-007).
//!
//! The registry's detector (`Registry::find_deadlock_victim`) only sees the transactions of one
//! coordinator. A cycle whose members are coordinated on different nodes, or wait on intents in
//! different ranges, needs state every member can reach. That state is kept **per range, in
//! memory**, with no change to the transaction record (PD-448 (a)):
//!
//! - **Wait state** ([`WaitStates`], one per [`RangeEvaluator`](crate::RangeEvaluator)): a waiting transaction
//!   publishes its wait-for edge (holder id, holder anchor key, its own priority and start
//!   timestamp) in the range holding **its own anchor key** — the range that also holds its
//!   record, which any other transaction finds from an intent's `TxnMeta::anchor_key`. The edge
//!   is published again on every wait slice, stamped with the range's HLC wall time, and
//!   ignored once older than the probe TTL (`probe_ttl`): a coordinator that crashed or lost
//!   its messages leaves nothing that outlives it by more than the TTL.
//! - **Probe** (`Core::probe_deadlock`): after publishing, the waiter follows the chain hop by
//!   hop, asking the range of each holder's anchor for that holder's edge, up to
//!   `DEADLOCK_MAX_DEPTH` hops. A chain that returns to the waiter is a cycle: its victim is
//!   chosen by the rule of §5.2 (lowest priority, then youngest = largest start timestamp, then
//!   largest id) — deterministic, so every member that detects the same cycle picks the same
//!   victim — and marked *doomed* in the victim's anchor range. A chain that ends (a holder not
//!   waiting, an expired edge) or loops elsewhere is not a cycle through the waiter: nothing
//!   happens (no false positive from a chain).
//! - **Victim**: a doomed waiter finds the mark on its next wait slice (`txn/wait.rs`) and
//!   aborts itself with `AbortReason::Deadlock` (`RGN-2005`, retryable); its cleanup removes its
//!   intents and the other members proceed. A victim registered on the detecting coordinator is
//!   also aborted at once through the registry.
//!
//! # Faults
//! Every hop is idempotent and every probe is retried on the next slice, so a lost hop
//! ([`PROBE_LOST_POINT`]) or a routing error only delays detection by one slice. A range whose
//! lease or leadership moved starts with an empty [`WaitStates`]; the waiters publish again
//! within a slice. A crashed coordinator's edges expire after the TTL and its record after
//! `txn.liveness_timeout` (then any pusher aborts it, §5.1).
//!
//! # Locking
//! The wait-state mutex is a leaf: it is taken alone, never with a range latch or a
//! transaction state mutex.

use std::{
    cmp::Reverse,
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use rustegon_mvcc::{Timestamp, TxnId};
use rustegon_sim_api::fault_point;

use crate::{
    config::TxnConfig,
    coordinator::Core,
    error::AbortReason,
    eval::{RangeRequest, RangeResponse},
    registry::DEADLOCK_MAX_DEPTH,
};

/// Shortest interval between two probe rounds (doom check, edge publication, probe) of one
/// waiter once a round reached another node (PD-562): well below the edge TTL
/// (`MIN_PROBE_TTL`), so an edge never expires between rounds, and far below the 1 s detection
/// target. Rounds that stay on this node keep running every wait slice.
pub(crate) const PROBE_INTERVAL: Duration = Duration::from_millis(50);

/// Fault point of one probe hop: a `Crash` there loses that hop (the probe message), it does
/// not stop the node. Not in `FAULT_POINTS` (those are crash points of the commit protocols).
pub const PROBE_LOST_POINT: &str = "txn.deadlock.probe_lost";

/// Shortest probe TTL: well above a wait slice under load, well below the 1 s target.
const MIN_PROBE_TTL: Duration = Duration::from_millis(250);

/// How long a published edge stays valid without being published again (module docs).
#[must_use]
pub(crate) fn probe_ttl(config: &TxnConfig) -> Duration {
    MIN_PROBE_TTL.max(config.wait_slice.saturating_mul(50))
}

/// A waiter's wait-for edge, as its anchor range keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitEdge {
    /// The waiter's numeric priority (§5.3).
    pub priority: u32,
    /// The waiter's start timestamp (victim tie-break: youngest loses).
    pub start_ts: Timestamp,
    /// The transaction whose intent the waiter waits for.
    pub holder: TxnId,
    /// That transaction's anchor key: the next hop of a probe.
    pub holder_anchor: Vec<u8>,
}

#[derive(Debug)]
struct Entry {
    edge: WaitEdge,
    /// HLC wall time (ns) of the range when the edge was last published.
    stamped: u64,
    /// Chosen as a deadlock victim; consumed by the waiter.
    doomed: bool,
}

/// The wait states of the transactions anchored in one range (module docs).
#[derive(Debug, Default)]
pub struct WaitStates {
    map: Mutex<HashMap<TxnId, Entry>>,
}

impl WaitStates {
    fn map(&self) -> MutexGuard<'_, HashMap<TxnId, Entry>> {
        // Every operation is one map update: poison carries no information.
        self.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Publishes (or refreshes) `waiter`'s edge at wall time `now`; a doom mark survives.
    pub(crate) fn publish(&self, waiter: TxnId, edge: WaitEdge, now: u64) {
        let mut map = self.map();
        match map.get_mut(&waiter) {
            Some(e) => {
                e.edge = edge;
                e.stamped = now;
            }
            None => {
                map.insert(
                    waiter,
                    Entry {
                        edge,
                        stamped: now,
                        doomed: false,
                    },
                );
            }
        }
    }

    /// Removes `waiter`'s edge (it stopped waiting), with any doom mark: it is no longer in a
    /// cycle.
    pub(crate) fn clear(&self, waiter: &TxnId) {
        self.map().remove(waiter);
    }

    /// `waiter`'s edge if published within `ttl` of `now`; an expired one is dropped.
    pub(crate) fn edge(&self, waiter: &TxnId, now: u64, ttl: Duration) -> Option<WaitEdge> {
        let ttl = u64::try_from(ttl.as_nanos()).unwrap_or(u64::MAX);
        let mut map = self.map();
        let fresh = map
            .get(waiter)
            .map(|e| now.saturating_sub(e.stamped) <= ttl)?;
        if fresh {
            map.get(waiter).map(|e| e.edge.clone())
        } else {
            map.remove(waiter);
            None
        }
    }

    /// Marks `waiter` as a deadlock victim; `false` if it has no edge here (no longer waiting).
    pub(crate) fn doom(&self, waiter: &TxnId) -> bool {
        self.map()
            .get_mut(waiter)
            .map(|e| e.doomed = true)
            .is_some()
    }

    /// Whether `waiter` was marked as a victim (the mark is consumed).
    pub(crate) fn take_doomed(&self, waiter: &TxnId) -> bool {
        self.map()
            .get_mut(waiter)
            .is_some_and(|e| std::mem::take(&mut e.doomed))
    }

    /// Forgets every wait state: what a range starts with after its lease or leadership moved
    /// (the new holder's evaluator has none). Waiters publish again within a slice.
    pub fn forget_all(&self) {
        self.map().clear();
    }

    /// Number of published edges (tests, diagnostics).
    #[must_use]
    pub fn len(&self) -> usize {
        self.map().len()
    }

    /// Whether no edge is published.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One member of a probed chain.
struct Member {
    id: TxnId,
    priority: u32,
    start_ts: Timestamp,
    anchor: Vec<u8>,
}

/// A probe's outcome (PD-562): the victim it marked, and whether any of its requests reached
/// another node (the waiter then probes at most every `PROBE_INTERVAL`).
#[derive(Debug, Default)]
pub(crate) struct Probe {
    pub(crate) victim: Option<TxnId>,
    pub(crate) remote: bool,
}

impl Core {
    /// Sends a wait-state request to the range of `anchor`: evaluated on its leaseholder,
    /// here or remotely (`crate::eval`, PD-562). `None` on a routing or transport error (best
    /// effort: module docs, "Faults"). Records in `remote` whether the range was evaluated
    /// elsewhere.
    fn wait_request(
        &self,
        anchor: &[u8],
        req: &RangeRequest,
        remote: &mut bool,
    ) -> Option<RangeResponse> {
        let range = self.range_for(anchor).ok()?;
        *remote |= !range.evaluates_locally();
        self.eval(&range, req).ok()
    }

    /// Publishes `waiter`'s `edge` in the range of `anchor` (its own anchor key). Best effort:
    /// a routing error only delays detection (module docs, "Faults"). Returns whether the range
    /// was evaluated on another node.
    pub(crate) fn publish_wait(&self, waiter: TxnId, anchor: &[u8], edge: WaitEdge) -> bool {
        let mut remote = false;
        let req = RangeRequest::PublishWait {
            waiter,
            anchor: anchor.to_vec(),
            edge,
        };
        self.wait_request(anchor, &req, &mut remote);
        remote
    }

    /// Removes `waiter`'s edge from the range of `anchor` (best effort: it expires anyway).
    pub(crate) fn clear_wait(&self, waiter: &TxnId, anchor: &[u8]) {
        let req = RangeRequest::ClearWait {
            waiter: *waiter,
            anchor: anchor.to_vec(),
        };
        self.wait_request(anchor, &req, &mut false);
    }

    /// Whether `waiter` (anchored at `anchor`) was chosen as a deadlock victim.
    pub(crate) fn take_doomed(&self, waiter: &TxnId, anchor: &[u8]) -> bool {
        let req = RangeRequest::TakeDoomed {
            waiter: *waiter,
            anchor: anchor.to_vec(),
        };
        matches!(
            self.wait_request(anchor, &req, &mut false),
            Some(RangeResponse::Present(true))
        )
    }

    /// Probes the wait-for chain from `waiter` (anchored at `anchor`, waiting per `edge`) across
    /// ranges and coordinators (module docs). On a cycle through `waiter`, marks its victim in
    /// the victim's anchor range (and aborts it at once if it is registered here) and returns
    /// the victim's id. Each hop is a request to the leaseholder of the holder's anchor range,
    /// never a stale local evaluator (`RangeEvaluator::evaluate_wait`).
    pub(crate) fn probe_deadlock(&self, waiter: TxnId, anchor: &[u8], edge: &WaitEdge) -> Probe {
        let mut probe = Probe::default();
        probe.victim = self.probe_chain(waiter, anchor, edge, &mut probe.remote);
        probe
    }

    fn probe_chain(
        &self,
        waiter: TxnId,
        anchor: &[u8],
        edge: &WaitEdge,
        remote: &mut bool,
    ) -> Option<TxnId> {
        let ttl = probe_ttl(&self.config);
        let mut chain = vec![Member {
            id: waiter,
            priority: edge.priority,
            start_ts: edge.start_ts,
            anchor: anchor.to_vec(),
        }];
        let (mut next, mut next_anchor) = (edge.holder, edge.holder_anchor.clone());
        for _ in 0..DEADLOCK_MAX_DEPTH {
            if next == waiter {
                return self.doom_victim(chain, remote);
            }
            if chain.iter().any(|m| m.id == next) {
                // A cycle not through `waiter`: one of its members detects it.
                return None;
            }
            if fault_point!(PROBE_LOST_POINT, self.config.fault_node).is_crash() {
                return None;
            }
            let hop = RangeRequest::GetWaitEdge {
                waiter: next,
                anchor: next_anchor.clone(),
                ttl,
            };
            let Some(RangeResponse::Edge(Some(next_edge))) =
                self.wait_request(&next_anchor, &hop, remote)
            else {
                return None;
            };
            chain.push(Member {
                id: next,
                priority: next_edge.priority,
                start_ts: next_edge.start_ts,
                anchor: next_anchor,
            });
            next = next_edge.holder;
            next_anchor = next_edge.holder_anchor;
        }
        None
    }

    /// Marks the victim of the cycle `chain` (§5.2 rule; module docs).
    fn doom_victim(&self, chain: Vec<Member>, remote: &mut bool) -> Option<TxnId> {
        let victim = chain
            .into_iter()
            .min_by_key(|m| (m.priority, Reverse(m.start_ts), Reverse(m.id)))?;
        if fault_point!(PROBE_LOST_POINT, self.config.fault_node).is_crash() {
            return None;
        }
        let doom = RangeRequest::DoomWaiter {
            waiter: victim.id,
            anchor: victim.anchor.clone(),
        };
        let marked = matches!(
            self.wait_request(&victim.anchor, &doom, remote),
            Some(RangeResponse::Present(true))
        );
        if let Some(local) = self.registry.get(&victim.id) {
            local.abort_if_pending(AbortReason::Deadlock);
        } else if !marked {
            return None;
        }
        // Debug: every member re-detects the cycle each slice until the victim has left it.
        tracing::debug!(victim = ?victim.id, "distributed deadlock detected");
        Some(victim.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(holder: u8) -> WaitEdge {
        WaitEdge {
            priority: 1,
            start_ts: Timestamp::new(1, 0),
            holder: [holder; 16],
            holder_anchor: vec![holder],
        }
    }

    #[test]
    fn pd_560_edges_expire_and_doom_marks_are_consumed_once() {
        let w = WaitStates::default();
        let ttl = Duration::from_nanos(100);
        w.publish([1; 16], edge(2), 1_000);
        assert_eq!(w.edge(&[1; 16], 1_100, ttl), Some(edge(2)));
        assert!(!w.doom(&[9; 16]), "no edge, no mark");
        assert!(w.doom(&[1; 16]));
        // Re-publishing keeps the mark; taking it consumes it.
        w.publish([1; 16], edge(3), 1_050);
        assert!(w.take_doomed(&[1; 16]));
        assert!(!w.take_doomed(&[1; 16]));
        assert_eq!(w.edge(&[1; 16], 1_151, ttl), None, "expired");
        assert!(w.is_empty(), "an expired edge is dropped");
        w.publish([1; 16], edge(2), 2_000);
        w.clear(&[1; 16]);
        assert!(w.is_empty());
    }
}
