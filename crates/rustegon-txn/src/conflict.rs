// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! What a transaction does about another transaction's intent (transaction-management.md §5.1,
//! §7): resolve it (holder finished, or pushed out of the way), read past it (timestamp push),
//! or wait for the holder.
//!
//! # Holder state
//! - **Live holder** (in the registry): the decision is taken under the holder's state mutex,
//!   so it is atomic with the holder's own commit (`Pending → Committing`): a holder is either
//!   pushed before it starts committing, or the pusher waits for the outcome.
//! - **Unregistered holder** (its coordinator is gone, e.g. it ran before a crash): the
//!   persisted `TxnRecord` decides. It is read from the range holding the holder's anchor key,
//!   which may differ from the intent's range (transaction-management.md §13 "M6:
//!   range-scoped evaluation"). A missing record means aborted: a transaction writes its
//!   record with its first intent and a one-phase commit resolves every intent in the command
//!   that deletes the record, so an intent without a record can only belong to a transaction
//!   that never committed. A `PENDING` record whose heartbeat is older than
//!   `txn.liveness_timeout` is aborted by persisting `ABORTED` together with the resolution, in
//!   one command evaluated under the range latch after re-checking the record. When the record
//!   is in another range than the intent, `ABORTED` is persisted first (its range's command,
//!   under its latch, after the re-check) and the intent is resolved after it in its own
//!   range: an `ABORTED` record is final, so a crash in between leaves an intent anyone can
//!   resolve the same way. A parallel commit keeps its record until every other intent is
//!   resolved (`txn/parallel.rs`): a `COMMITTED` record resolves the intent at its timestamp,
//!   epoch and savepoint rollbacks; an expired `STAGING` record is decided by status recovery
//!   first (`recovery.rs`), a live one is waited for.
//!
//! # Push rules (§5.1)
//! - An expired holder (no heartbeat for `txn.liveness_timeout`) is aborted by anyone.
//! - A waiter with a strictly higher numeric priority pushes: a writer aborts the holder; a
//!   point reader pushes the holder's write timestamp above its read timestamp and reads past
//!   the intent. Equal priorities wait (deadlocks are detected, §5.2); the restart bump of §5.3
//!   makes long-retrying transactions win eventually.
//! - Scans wait instead of pushing timestamps (M2 simplification: reading past several intents
//!   of different holders would need MVCC reader support).
//!
//! A holder coordinated by another node is never in this node's registry: it is handled through
//! its record, read and rewritten by range requests on the leaseholder of its anchor's range
//! (`crate::eval`, PD-550, PD-553). Such a holder is waited for until it finishes or its
//! persisted heartbeat expires; pushing it by priority and detecting deadlocks across nodes
//! are later work (distributed deadlock detection, PD-555).

use rustegon_mvcc::{
    Intent, IntentResolution, Timestamp, TxnId, TxnRecord, TxnStatus as RecordStatus,
};

use std::sync::Arc;

use crate::{
    coordinator::Core,
    error::{AbortReason, Result, TxnError},
    eval::{RangeRequest, RangeResponse},
    fault,
    range::Range,
    registry::{Status, TxnShared},
    txn::unexpected,
};

/// The kind of access that met the intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    /// A write (or the read of a read-modify-write).
    Write,
    /// A point read at `read_ts`.
    PointRead {
        /// The reader's timestamp.
        read_ts: Timestamp,
    },
    /// A span read.
    Scan,
}

/// The decision about one conflicting intent.
#[derive(Debug)]
pub(crate) enum Decision {
    /// The holder finished on its own: its intent is resolved with this outcome (in wait-queue
    /// order).
    Finished(IntentResolution),
    /// The waiter aborted the holder: resolve now; `persist_abort` for an unregistered holder,
    /// whose record must say `ABORTED` in the same command.
    Pushed {
        /// Abort resolution of the holder.
        resolution: IntentResolution,
        /// Whether the abort must be persisted in the holder's record.
        persist_abort: bool,
    },
    /// The holder's timestamp was pushed above the reader's: read past its intent.
    ReadPast,
    /// Wait for the holder (`None`: an unregistered holder, polled).
    Wait(Option<Arc<TxnShared>>),
}

impl Core {
    /// Decides about `intent` for a waiter of numeric priority `priority` (module docs).
    ///
    /// # Errors
    /// [`TxnError::Conflict`] for a holder whose commit outcome is unknown; storage and
    /// replica errors reading the record or recovering it.
    pub(crate) fn decide(
        &self,
        intent: &Intent,
        priority: u32,
        access: Access,
    ) -> Result<Decision> {
        match self.registry.get(&intent.meta.txn_id) {
            Some(holder) => self.decide_live(holder, priority, access),
            None => self.decide_from_record(intent),
        }
    }

    fn decide_live(
        &self,
        holder: Arc<TxnShared>,
        priority: u32,
        access: Access,
    ) -> Result<Decision> {
        let txn_id = holder.id;
        let mut st = holder.lock();
        let decision = match st.status.clone() {
            Status::Committed {
                commit_ts,
                epoch,
                ignored,
            } => Decision::Finished(IntentResolution::Commit {
                txn_id,
                epoch,
                commit_ts,
                ignored_seq_ranges: ignored,
            }),
            Status::Aborted(_) => Decision::Finished(IntentResolution::Abort { txn_id }),
            Status::Ambiguous => {
                return Err(TxnError::Conflict(
                    "conflicting intent of a transaction whose commit outcome is unknown".into(),
                ));
            }
            Status::Committing => {
                drop(st);
                return Ok(Decision::Wait(Some(holder)));
            }
            Status::Pending => {
                let idle = self.now().saturating_sub(st.last_heartbeat);
                if idle > self.config.liveness_timeout {
                    holder.set_status(&mut st, Status::Aborted(AbortReason::TimeoutPushed));
                    Decision::Pushed {
                        resolution: IntentResolution::Abort { txn_id },
                        persist_abort: false,
                    }
                } else if priority > st.priority {
                    match access {
                        Access::Write => {
                            holder.set_status(&mut st, Status::Aborted(AbortReason::Conflict));
                            Decision::Pushed {
                                resolution: IntentResolution::Abort { txn_id },
                                persist_abort: false,
                            }
                        }
                        Access::PointRead { read_ts } => {
                            // Timestamp push: the holder now commits above the reader, so the
                            // reader may ignore the intent (§5.1).
                            st.write_ts = st.write_ts.max(read_ts.next());
                            Decision::ReadPast
                        }
                        Access::Scan => {
                            drop(st);
                            return Ok(Decision::Wait(Some(holder)));
                        }
                    }
                } else {
                    drop(st);
                    return Ok(Decision::Wait(Some(holder)));
                }
            }
        };
        Ok(decision)
    }

    fn decide_from_record(&self, intent: &Intent) -> Result<Decision> {
        let txn_id = intent.meta.txn_id;
        let record = self.get_record(&intent.meta.anchor_key, &txn_id)?;
        let abort = IntentResolution::Abort { txn_id };
        let record = match record {
            // An expired STAGING record: its coordinator is gone, recover it (`recovery.rs`).
            Some(r) if r.status == RecordStatus::Staging && self.record_expired(&r) => {
                self.recover_staging(&intent.meta.anchor_key, &txn_id)?
            }
            other => other,
        };
        match record.map(|r| (r.status, self.record_expired(&r), r)) {
            None | Some((RecordStatus::Aborted, _, _)) => Ok(Decision::Finished(abort)),
            Some((RecordStatus::Pending, true, _)) => Ok(Decision::Pushed {
                resolution: abort,
                persist_abort: true,
            }),
            // A live coordinator may still prove (or lose) its writes: wait for it, or for
            // its record to expire.
            Some((RecordStatus::Pending | RecordStatus::Staging, _, _)) => Ok(Decision::Wait(None)),
            Some((RecordStatus::Committed, _, r)) => Ok(Decision::Finished(committed(txn_id, &r))),
        }
    }

    /// The record of `txn_id` at `anchor`, read in the anchor's range.
    pub(crate) fn get_record(&self, anchor: &[u8], txn_id: &TxnId) -> Result<Option<TxnRecord>> {
        let req = RangeRequest::GetRecord {
            anchor: anchor.to_vec(),
            txn_id: *txn_id,
        };
        match self.eval(&self.range_for(anchor)?, &req)? {
            RangeResponse::Record(record) => Ok(record),
            other => Err(unexpected(&other)),
        }
    }

    /// Whether a persisted record's heartbeat is older than `txn.liveness_timeout` (HLC wall
    /// time: records carry no monotonic time).
    fn record_expired(&self, record: &TxnRecord) -> bool {
        crate::eval::record_expired(self.hlc.now(), record, &self.config)
    }

    /// [`RangeRequest::AbortExpired`] in the range holding `anchor`: the record's status after
    /// it (`ABORTED` if it was `PENDING` and expired), with the intents at `resolve` resolved
    /// as aborted once it is aborted or missing.
    pub(crate) fn abort_expired(
        &self,
        range: &Range,
        anchor: &[u8],
        txn_id: &TxnId,
        resolve: Vec<Vec<u8>>,
    ) -> Result<Option<RecordStatus>> {
        let req = RangeRequest::AbortExpired {
            anchor: anchor.to_vec(),
            txn_id: *txn_id,
            resolve,
        };
        match self.eval(range, &req)? {
            RangeResponse::Status(status) => Ok(status),
            other => Err(unexpected(&other)),
        }
    }

    /// Resolves `intent` with `resolution` in one command under the write latch of the range
    /// holding it. With `persist_abort`, the holder's record is re-read first and, if it is
    /// still `PENDING` and expired, rewritten as `ABORTED` — in the same command when the
    /// record is in the same range, before it otherwise (module docs); if the holder
    /// heartbeated or finished meanwhile, nothing is done (the caller decides again).
    ///
    /// # Errors
    /// MVCC and replica errors (nothing is resolved then; a persisted `ABORTED` stays).
    pub(crate) fn resolve(
        &self,
        intent: &Intent,
        resolution: &IntentResolution,
        persist_abort: bool,
    ) -> Result<()> {
        let anchor = &intent.meta.anchor_key;
        let txn_id = &intent.meta.txn_id;
        let range = self.range_for(&intent.key)?;
        if persist_abort {
            let record_range = self.range_for(anchor)?;
            if record_range.range_id() == range.range_id() {
                fault::hit("txn.resolve.before_intent", self.config.fault_node)?;
                let status =
                    self.abort_expired(&range, anchor, txn_id, vec![intent.key.clone()])?;
                if matches!(status, None | Some(RecordStatus::Aborted)) {
                    fault::hit("txn.resolve.after_intent", self.config.fault_node)?;
                }
                return Ok(());
            }
            match self.abort_expired(&record_range, anchor, txn_id, Vec::new())? {
                None | Some(RecordStatus::Aborted) => {}
                Some(_) => return Ok(()),
            }
            fault::hit("txn.resolve.after_abort_record", self.config.fault_node)?;
        }
        fault::hit("txn.resolve.before_intent", self.config.fault_node)?;
        let req = RangeRequest::Resolve {
            keys: vec![intent.key.clone()],
            resolution: resolution.clone(),
            delete_record: None,
        };
        match self.eval(&range, &req)? {
            RangeResponse::Done => {}
            other => return Err(unexpected(&other)),
        }
        fault::hit("txn.resolve.after_intent", self.config.fault_node)?;
        Ok(())
    }

    /// The persisted outcome of `txn_id` when its coordinator is not in this process (module
    /// docs, "Unregistered holder"; transaction-management.md §7; PD-121): what
    /// `TransactionService.Status` answers for a transaction opened before a restart.
    ///
    /// Safety: a one-phase commit resolves every intent in the command that deletes the record,
    /// a rollback deletes it too, and committed versions do not carry the transaction id, so a
    /// **missing record proves nothing** (the transaction may have committed) and yields
    /// `None`, never an abort. Only a record proves something:
    /// - `PENDING` and expired (no heartbeat for `txn.liveness_timeout`): aborted durably here,
    ///   as a pusher meeting one of its intents would (`ABORTED` record and the resolution of
    ///   the intent at the anchor key in one command, under the write latch, after re-reading
    ///   the record), then [`OrphanStatus::Aborted`]. The re-read under the latch excludes a
    ///   concurrent commit or rollback: both delete the record under the same latch. Its other
    ///   intents are resolved lazily by whoever meets them (the record says `ABORTED`); a 1PC
    ///   record does not list them (`lock_spans` is empty).
    /// - `STAGING` and expired: decided by status recovery (`recovery.rs`), then what it decided
    ///   (TC-TXN-010: the true outcome of an ambiguous parallel commit).
    /// - `PENDING` or `STAGING` not yet expired: [`OrphanStatus::InDoubt`].
    /// - `ABORTED` / `COMMITTED`: what it says.
    ///
    /// A transaction still registered in this process is not an orphan: `None` (its handle's
    /// owner answers for it). An id is never registered again once unregistered, so the check
    /// needs no latch.
    ///
    /// Cost: one scan of the transaction-record keyspace per range until the record is found
    /// ([`rustegon_mvcc::MvccReader::find_txn_record`]); the record is then read again and
    /// handled in its anchor's range (a range sharing its node's engine with others may have
    /// found a follower's copy of another range's record).
    ///
    /// # Errors
    /// Storage, corruption and replica errors.
    pub(crate) fn orphan_status(&self, txn_id: &TxnId) -> Result<Option<OrphanStatus>> {
        if self.registry.get(txn_id).is_some() {
            return Ok(None);
        }
        // shortcut: ranges sharing one engine (a store) scan the same keyspace again when the
        // record is absent; a per-range record index replaces it if that shows in profiles.
        let mut found = None;
        for range in self.router.ranges() {
            match self.eval(&range, &RangeRequest::FindRecord { txn_id: *txn_id })? {
                RangeResponse::Found(Some((anchor, _))) => {
                    found = Some(anchor);
                    break;
                }
                RangeResponse::Found(None) => {}
                other => return Err(unexpected(&other)),
            }
        }
        let Some(anchor) = found else {
            return Ok(None);
        };
        let Some(record) = self.get_record(&anchor, txn_id)? else {
            return Ok(None);
        };
        let status = match record.status {
            // TxnStatus of an ambiguous parallel commit (TC-TXN-010): decided by recovery.
            RecordStatus::Staging if self.record_expired(&record) => {
                self.recover_staging(&anchor, txn_id)?.map(|r| r.status)
            }
            RecordStatus::Pending if self.record_expired(&record) => {
                fault::hit("txn.orphan.before_abort", self.config.fault_node)?;
                let range = self.range_for(&anchor)?;
                // The anchor holds the transaction's first intent unless someone already
                // resolved it.
                let status = self.abort_expired(&range, &anchor, txn_id, vec![anchor.clone()])?;
                if status == Some(RecordStatus::Aborted) {
                    fault::hit("txn.orphan.after_abort", self.config.fault_node)?;
                }
                status
            }
            other => Some(other),
        };
        Ok(status.map(|s| match s {
            RecordStatus::Aborted => OrphanStatus::Aborted,
            RecordStatus::Committed => OrphanStatus::Committed,
            RecordStatus::Pending | RecordStatus::Staging => OrphanStatus::InDoubt,
        }))
    }
}

/// The resolution of `txn_id`'s intents by its `COMMITTED` record (parallel commit: the
/// record carries the commit timestamp, epoch and final savepoint rollbacks, PD-500).
pub(crate) fn committed(txn_id: TxnId, record: &TxnRecord) -> IntentResolution {
    IntentResolution::Commit {
        txn_id,
        epoch: record.epoch,
        commit_ts: record.write_ts,
        ignored_seq_ranges: record.ignored_seq_ranges.clone(),
    }
}

/// The persisted outcome of a transaction whose coordinator is gone
/// ([`crate::TxnCoordinator::orphan_status`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrphanStatus {
    /// Its record says it is (or was just made) aborted.
    Aborted,
    /// Its record says it committed (parallel commit records only; 1PC deletes the record).
    Committed,
    /// Not decided yet: a `PENDING` or `STAGING` record still within `txn.liveness_timeout`
    /// (aborted, or recovered, once it expires).
    InDoubt,
}
