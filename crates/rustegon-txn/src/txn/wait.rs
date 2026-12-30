// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Waiting on conflicting intents (transaction-management.md §5): the waiter joins the key's
//! wait queue, records its wait-for edge, runs the local deadlock detector and re-evaluates the
//! push decision (`conflict.rs`) every `wait_slice` until the intent can be resolved or read
//! past. Every slice also checks the waiter's own state (it may have been chosen as a deadlock
//! victim or exceeded its duration) and counts as its heartbeat.
//!
//! A waiter that holds intents (it has an anchor, so others may wait for it) also publishes its
//! edge in its anchor's range on every slice and, when the local detector finds no cycle,
//! probes the chain across ranges and coordinators (`crate::deadlock`, §5.2, PD-448 (a)); a
//! doom mark left there by any member's probe aborts it with `Deadlock` on its next slice.
//! These probe rounds (doom check, publication, probe) run every slice while they stay on this
//! node, and at most every `deadlock::PROBE_INTERVAL` once one of their requests went to
//! another node (PD-562).
//!
//! # Hot keys (PD-826)
//! A waiter that holds intents makes others wait while it waits. On a key many want, each such
//! waiter holds its other keys longer the longer the queue is, so more transactions queue there
//! too: past some number of transactions under way the store commits less with every one more,
//! and stays so when the load falls back. A transaction with intents therefore joins a queue
//! only behind [`crate::TxnConfig::max_waiters_ahead`] others; else it is aborted at once
//! (`RGN-2002` `conflict`, retryable), which frees its keys, and its client tries again after a
//! backoff. One without intents holds nobody up and waits as before (a single statement, the
//! first write of a transaction), and one of a higher priority pushes the holder and never
//! gets here.
//!
//! No latch is held while waiting; the only lock held across a blocking wait is the mutex of
//! the condition variable waited on (the holder's state, the waiter's own state, or the wait
//! queues), each a leaf at that point.

use std::sync::Arc;

use rustegon_mvcc::{Intent, TxnId};

use super::Txn;
use crate::{
    conflict::{Access, Decision},
    coordinator::Core,
    deadlock::{PROBE_INTERVAL, WaitEdge},
    error::{AbortReason, Result, TxnError},
    lock_table::QueueSlot,
};

impl Txn {
    /// Waits until every intent in `intents` is resolved (or, for a single intent met by a
    /// point read, until the reader may read past it: returns its holder).
    pub(super) fn wait_conflicts(
        &mut self,
        intents: &[Intent],
        access: Access,
    ) -> Result<Option<TxnId>> {
        let single = intents.len() == 1;
        for intent in intents {
            if intent.meta.txn_id == self.shared.id {
                return Err(TxnError::Internal(
                    "own intent reported as a conflict".into(),
                ));
            }
            let read_past = self.wait_one(intent, access)?;
            if single && read_past {
                return Ok(Some(intent.meta.txn_id));
            }
        }
        Ok(None)
    }

    /// Waits for one intent; `true` if the caller may read past it.
    fn wait_one(&mut self, intent: &Intent, access: Access) -> Result<bool> {
        let core = Arc::clone(&self.core);
        // The wait queue of the range holding the intent; the registry is the node's.
        let range = core.range_for(&intent.key)?;
        let slot = range.locks().enqueue(&intent.key, self.shared.id);
        let result = self.wait_loop(&core, &slot, intent, access);
        self.shared.set_waiting_on(None);
        if let Some(anchor) = &self.anchor {
            core.clear_wait(&self.shared.id, anchor);
        }
        drop(slot);
        result
    }

    fn wait_loop(
        &mut self,
        core: &Core,
        slot: &QueueSlot<'_>,
        intent: &Intent,
        access: Access,
    ) -> Result<bool> {
        let slice = core.config.wait_slice;
        let mut yielded = false;
        let mut admitted = false;
        // When the next probe round is due (module docs, PD-562): every slice while rounds stay
        // on this node, every `PROBE_INTERVAL` once one reached another node.
        let mut next_round = core.now();
        loop {
            let round = core.now() >= next_round;
            // A doom mark from a distributed probe (`crate::deadlock`): abort before the check,
            // which then reports `Deadlock` and cleans up.
            if round
                && let Some(anchor) = &self.anchor
                && core.take_doomed(&self.shared.id, anchor)
                && self.shared.abort_if_pending(AbortReason::Deadlock)
            {
                tracing::info!(victim = ?self.shared.id, "deadlock victim (distributed probe)");
            }
            self.check_active()?;
            if crate::settle::statement_cancelled() {
                return Err(TxnError::Cancelled);
            }
            let priority = self.shared.lock().priority;
            match core.decide(intent, priority, access)? {
                Decision::ReadPast => return Ok(true),
                Decision::Pushed {
                    resolution,
                    persist_abort,
                } => {
                    core.resolve(intent, &resolution, persist_abort)?;
                    return Ok(false);
                }
                Decision::Finished(resolution) => {
                    // Wait-queue order: the head resolves and retries first. Others yield to
                    // it for one slice only: the head may itself be waiting for another
                    // holder, and a queue edge is not in the wait-for graph, so waiting for
                    // it indefinitely could hide a deadlock.
                    if slot.is_head() || yielded {
                        core.resolve(intent, &resolution, false)?;
                        return Ok(false);
                    }
                    yielded = true;
                    slot.wait_turn(slice);
                }
                Decision::Wait(holder) => {
                    if !admitted
                        && self.anchor.is_some()
                        && slot.ahead() >= core.config.max_waiters_ahead
                    {
                        return Err(self.abort(AbortReason::Conflict));
                    }
                    admitted = true;
                    self.shared.set_waiting_on(Some(intent.meta.txn_id));
                    let local = core.registry.find_deadlock_victim(&self.shared);
                    if round {
                        let (remote, self_victim) =
                            self.probe_round(core, intent, priority, local.is_none());
                        // A self-victim takes its doom mark at once, on the next iteration.
                        next_round = if remote && !self_victim {
                            core.now() + PROBE_INTERVAL
                        } else {
                            core.now()
                        };
                        if self_victim {
                            continue;
                        }
                    }
                    if let Some(victim) = local {
                        // The victim notices on its next check and removes its intents. Until
                        // it has, the cycle is still visible here: keep waiting (below) instead
                        // of re-detecting in a busy loop; only a self-victim re-checks at once.
                        if victim.abort_if_pending(AbortReason::Deadlock) {
                            tracing::info!(
                                victim = ?victim.id,
                                waiter = ?self.shared.id,
                                "deadlock detected"
                            );
                        }
                        if victim.id == self.shared.id {
                            continue;
                        }
                    }
                    // Persist the heartbeat (at most every `txn.heartbeat_interval`): another
                    // coordinator judges this waiter by its record, and a waiter of a remote
                    // holder would otherwise look expired after `txn.liveness_timeout` and be
                    // push-aborted behind its coordinator's back (PD-563). A failure only
                    // matters after a crash; an abort it reports (it runs the same check as the
                    // loop) is returned as is: the next check would report it as RGN-2002.
                    // Whenever a pusher on another node may meet this waiter: it waits on an
                    // unregistered holder, or its coordinator routes ranges to other nodes (a
                    // gateway, PD-563: there any waiter may be judged by its record). A
                    // coordinator whose ranges are all local keeps the M2 behaviour (and the
                    // single-coordinator simulator runs their seeded histories).
                    let heartbeat = if holder.is_none() || core.remote_capable {
                        self.heartbeat()
                    } else {
                        Ok(())
                    };
                    match heartbeat {
                        Err(
                            e @ (TxnError::Deadlock
                            | TxnError::Aborted { .. }
                            | TxnError::Timeout { .. }
                            | TxnError::Conflict(_)
                            | TxnError::InvalidArgument(_)),
                        ) => return Err(e),
                        Err(e) => {
                            tracing::debug!(txn = ?self.shared.id, error = %e, "waiter heartbeat");
                        }
                        Ok(()) => {}
                    }
                    match holder {
                        Some(holder) => holder.wait_for_change(slice),
                        // Unregistered holder: poll its record each slice (woken early only if
                        // this transaction itself is aborted).
                        None => self.shared.wait_for_change(slice),
                    }
                }
            }
        }
    }

    /// One probe round (module docs, `crate::deadlock`; PD-562): publishes this waiter's edge
    /// in its anchor's range and, when the registry's detector found no cycle
    /// (`probe` true), probes the chain. Returns whether any request of the round was evaluated
    /// on another node, and whether the probe chose this transaction as the victim. A waiter
    /// without an anchor holds no intent: nobody waits for it, it publishes nothing.
    fn probe_round(
        &self,
        core: &Core,
        intent: &Intent,
        priority: u32,
        probe: bool,
    ) -> (bool, bool) {
        let Some(anchor) = &self.anchor else {
            return (false, false);
        };
        let edge = WaitEdge {
            priority,
            start_ts: self.shared.start_ts,
            holder: intent.meta.txn_id,
            holder_anchor: intent.meta.anchor_key.clone(),
        };
        let mut remote = core.publish_wait(self.shared.id, anchor, edge.clone());
        if !probe {
            return (remote, false);
        }
        let found = core.probe_deadlock(self.shared.id, anchor, &edge);
        remote |= found.remote;
        (remote, found.victim == Some(self.shared.id))
    }
}
