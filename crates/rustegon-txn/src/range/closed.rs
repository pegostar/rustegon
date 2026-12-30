// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Per-range closed timestamps (replication.md §5 "Closed timestamps as implemented",
//! data-model.md §9; TC-REP-006, FR-CDC-004; PD-578 (a), PD-580…PD-583).
//!
//! A range's leaseholder publishes, through the range's log, a closed timestamp `ct` with the
//! promise that **no committed version at or below `ct` is applied to the range after the
//! publishing entry**. On a store with several ranges the transactions that hold intents in a
//! range are coordinated by any gateway, so this node's registry cannot bound them; the range's
//! own intents do:
//!
//! 1. `T` (the HLC minus the target lag) is closed for new writes: under the range's
//!    exclusive latch the timestamp cache's low-water mark rises to `T`, so every write the
//!    leaseholder evaluates afterwards — intent or single-key fast path, from this node's
//!    coordinator or a remote one (`RoutedRange` requests are evaluated here) — lands above `T`.
//! 2. What can still commit at or below `T` is a transaction that holds an intent in the range
//!    at a write timestamp `w <= T`: a commit resolves its intent at `c >= w` (MVCC refuses a
//!    commit below the intent, `MvccWriter::resolve_intent`), and a `STAGING` record is decided
//!    by intents that exist here too. So the bound is `min(T, just_below(min w))` over the
//!    intents the range holds when the latch is held: every one of them was proposed under this
//!    latch before (and applied: a proposal returns once applied), every later one is above `T`.
//! 3. The bound goes into the log after every command proposed before it, together with the
//!    descriptor generation it was computed for: `RaftStore::start_closed_at` publishes nothing
//!    once the range split or merged since or while a split or merge is in flight (a bound over
//!    the old span must not cover keys a merge brought in).
//!
//! Invariant kept along the log (what makes splits and merges safe, PD-582): every intent of a
//! range is above its applied closed timestamp. A split's right range inherits the left one's
//! timestamp (its intents were the left range's); a merge keeps the smaller of the two.
//!
//! **The intent index** ([`IntentIndex`], PD-581). Scanning the range at every publication
//! would cost `O(range)` every 200 ms. Instead each evaluator keeps the intents of its range in
//! memory, maintained from the batches it proposes (all intents of a range are written and
//! removed by its leaseholder's evaluator: `rustegon_mvcc::intents::intents_of`), exact for one *epoch* — the Raft
//! term it leads in (only it proposes in that term) and the descriptor generation (span). A
//! new epoch, an evaluator new to the range, a batch the index cannot read (a range deletion)
//! or a proposal whose outcome is unknown make it rebuild: an empty command first, proposed and
//! awaited outside the latch (once it applied, every command proposed before is applied too),
//! then, under the latch and only if no proposal failed meanwhile, one scan of the range's
//! intents (`O(range)`, rare). The smallest entry is checked against the engine
//! before it is used, so an entry left behind by a removal the index missed only delays the
//! bound until the next publication and never lowers safety.

use std::collections::{BTreeSet, HashMap};

use rustegon_mvcc::{
    QueuedClosed, ReplicaCommand, ReplicaError, Timestamp,
    intents::{IntentDelta, scan_intents},
    just_below,
};

use super::RangeEvaluator;
use crate::error::{Result, TxnError};

/// The intents of one range (module docs).
#[derive(Debug, Default)]
pub(crate) struct IntentIndex {
    /// `(term, generation)` the index is exact for; `None`: rebuild before use.
    epoch: Option<(u64, u64)>,
    by_key: HashMap<Vec<u8>, Timestamp>,
    order: BTreeSet<(Timestamp, Vec<u8>)>,
    /// How often the index was dropped for a batch it could not follow or a proposal with an
    /// unknown outcome: a rebuild trusts its barrier only if none happened after it.
    drops: u64,
}

impl IntentIndex {
    /// Whether the index is maintained (a batch's intents are only worth reading then).
    pub(crate) fn is_tracking(&self) -> bool {
        self.epoch.is_some()
    }

    fn insert(&mut self, key: Vec<u8>, ts: Timestamp) {
        if let Some(old) = self.by_key.insert(key.clone(), ts) {
            self.order.remove(&(old, key.clone()));
        }
        self.order.insert((ts, key));
    }

    fn remove(&mut self, key: &[u8]) {
        if let Some(old) = self.by_key.remove(key) {
            self.order.remove(&(old, key.to_vec()));
        }
    }

    /// Forgets everything: the next publication rebuilds.
    pub(crate) fn invalidate(&mut self) {
        self.clear();
        self.drops += 1;
    }

    fn clear(&mut self) {
        self.epoch = None;
        self.by_key.clear();
        self.order.clear();
    }

    fn first(&self) -> Option<(Timestamp, Vec<u8>)> {
        self.order.first().cloned()
    }

    /// The keys of the intents written at or below `before`, oldest first (PD-692).
    fn written_before(&self, before: Timestamp) -> Vec<Vec<u8>> {
        self.order
            .iter()
            .take_while(|(w, _)| *w <= before)
            .map(|(_, key)| key.clone())
            .collect()
    }

    /// Applies what a proposed batch did (`delta` from `rustegon_mvcc::intents::intents_of`)
    /// once its proposal returned: `Ok` means applied. A proposal that failed may still apply later (its outcome
    /// is unknown), so the index is dropped — except when nothing was logged: `RGN-3001` (not
    /// the leader: a later application belongs to another term, a new epoch anyway) and
    /// `RGN-3003` (refused before logging).
    pub(crate) fn note_proposed(
        &mut self,
        delta: Option<IntentDelta>,
        outcome: std::result::Result<(), &ReplicaError>,
    ) {
        if !self.is_tracking() {
            return;
        }
        match (outcome, delta) {
            (Ok(()), Some(delta)) => {
                for (key, ts) in delta {
                    match ts {
                        Some(ts) => self.insert(key, ts),
                        None => self.remove(&key),
                    }
                }
            }
            (Err(ReplicaError::NotLeader { .. }), _) => {}
            (Err(e), _) if e.is_range_mismatch() => {}
            // An applied batch the index cannot follow, or an unknown outcome.
            _ => self.invalidate(),
        }
    }
}

impl RangeEvaluator {
    /// The closed-timestamp bound of this range for `ts` (module docs, steps 1 and 2) and the
    /// descriptor generation it holds for (step 3). Raises the timestamp cache's low-water
    /// mark to `ts` (writers evaluated afterwards are pushed above it, a read refresh or a
    /// restart for serializable ones, as after a lease transfer).
    ///
    /// # Errors
    /// `RGN-3001` on a replica that may not propose; the errors of the barrier proposal and of
    /// the rebuild scan (nothing published then; the next round retries).
    pub fn closed_bound(&self, ts: Timestamp) -> Result<(Timestamp, u64)> {
        let not_leader = || {
            TxnError::Replica(ReplicaError::NotLeader {
                range_id: self.range_id(),
                leader: None,
            })
        };
        // Cheap refusal before the latch: most ranges of a node are led elsewhere.
        let Some(view) = self.replica.proposer_view() else {
            return Err(not_leader());
        };
        // A rebuild first needs every command this evaluator proposed before to be applied (one
        // whose outcome was unknown may still be in the log): an empty command proposed after
        // them is applied after them. It is proposed and awaited *outside* the latch, so a
        // leader cut off from its quorum never holds the range's writers behind it; the rebuild
        // under the latch then trusts it only if no proposal failed since (`drops`).
        let barrier = {
            let index = self.intent_index();
            (index.epoch != Some((view.term, view.generation))).then_some(index.drops)
        };
        if barrier.is_some() {
            // `rustegon-txn` does not depend on `rustegon-storage`, which names the batch type.
            #[allow(clippy::default_trait_access)]
            let empty = ReplicaCommand::new(self.hlc.now(), Default::default());
            crate::load::waiting(|| {
                self.replica
                    .propose(empty, crate::settle::request_deadline())
            })?;
        }
        let _latch = self.write_latch()?;
        let view = self.replica.proposer_view().ok_or_else(not_leader)?;
        // Step 1: nothing evaluated from now on lands at or below `ts`.
        self.ts_cache().raise_low_water(ts);
        let mut index = self.intent_index();
        let epoch = (view.term, view.generation);
        if index.epoch != Some(epoch) {
            if barrier != Some(index.drops) {
                return Err(TxnError::Replica(ReplicaError::Log(
                    rustegon_common::Error::new(
                        rustegon_common::ErrorCode::Unavailable,
                        format!(
                            "range {}: the intent index is being rebuilt",
                            self.range_id()
                        ),
                    )
                    .with_retryable(true),
                )));
            }
            index.clear();
            for (key, w) in scan_intents(self.replica.engine(), &view.start, &view.end)
                .map_err(ReplicaError::from)?
            {
                index.insert(key, w);
            }
            index.epoch = Some(epoch);
        }
        // Step 2, with the smallest entry checked against the engine (module docs): under the
        // latch nothing proposed by this evaluator is pending, so the engine is the truth.
        let reader = self.replica.reader();
        while let Some((w, key)) = index.first() {
            let found = reader
                .get_intent(&key)
                .map_err(ReplicaError::from)?
                .map(|i| i.meta.write_ts);
            match found {
                Some(now) if now == w => break,
                Some(now) => index.insert(key, now),
                None => index.remove(&key),
            }
        }
        let bound = index.first().map_or(ts, |(w, _)| ts.min(just_below(w)));
        Ok((bound, view.generation))
    }

    /// The keys of this range's intents written at or below `before`, oldest first, as the
    /// intent index last saw them (PD-692: the owners the closed-timestamp publisher pushes;
    /// an entry may be stale, the caller re-reads the intent).
    pub(crate) fn intents_written_before(&self, before: Timestamp) -> Vec<Vec<u8>> {
        self.intent_index().written_before(before)
    }

    /// Proposes this range's closed timestamp for `ts` (module docs) through its replica;
    /// [`Self::await_closed`] waits for it.
    ///
    /// # Errors
    /// As [`Self::closed_bound`]; the replica's publication errors.
    pub(crate) fn queue_closed(&self, ts: Timestamp) -> Result<Option<QueuedClosed>> {
        let (bound, generation) = self.closed_bound(ts)?;
        // Commits at or below the bound are applied; durable before anyone acts on it.
        self.settle_now()?;
        Ok(self.replica.queue_closed(bound, generation)?)
    }

    /// Waits for what [`Self::queue_closed`] proposed and returns the closed timestamp the
    /// replica applied then (`None`: none yet, or a replica that publishes nothing).
    ///
    /// # Errors
    /// The replica's publication errors.
    pub(crate) fn await_closed(&self, queued: Option<QueuedClosed>) -> Result<Option<Timestamp>> {
        if let Some(queued) = queued {
            self.replica
                .await_closed(queued, crate::settle::request_deadline())?;
        }
        Ok(self.replica.applied_closed())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn tc_rep_006_index_keeps_the_smallest_and_drops_on_unknown_outcomes() {
        let mut index = IntentIndex {
            epoch: Some((1, 0)),
            ..IntentIndex::default()
        };
        let (a, b) = (Timestamp::new(9, 0), Timestamp::new(4, 0));
        index.note_proposed(
            Some(vec![(b"a".to_vec(), Some(a)), (b"b".to_vec(), Some(b))]),
            Ok(()),
        );
        assert_eq!(index.first().unwrap().0, b);
        index.note_proposed(Some(vec![(b"b".to_vec(), None)]), Ok(()));
        assert_eq!(index.first().unwrap().0, a);
        // Not logged: kept.
        let not_leader = ReplicaError::NotLeader {
            range_id: 1,
            leader: None,
        };
        index.note_proposed(Some(vec![(b"a".to_vec(), None)]), Err(&not_leader));
        assert_eq!(index.first().unwrap().0, a);
        // Unknown outcome: rebuilt.
        let unknown = ReplicaError::Log(rustegon_common::Error::new(
            rustegon_common::ErrorCode::CommitOutcomeUnknown,
            "lost",
        ));
        index.note_proposed(Some(Vec::new()), Err(&unknown));
        assert!(!index.is_tracking());
        assert!(index.first().is_none());
    }
}
