// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Status recovery of a parallel commit (transaction-management.md §6; FR-TXN-004, TC-TXN-005,
//! PD-502): deciding a `STAGING` record whose coordinator is gone.
//!
//! A transaction is **implicitly committed** when its record is `STAGING` at `T` and every
//! write listed in `in_flight_writes` has a durable intent of the record's epoch, of that
//! sequence number, at a timestamp `≤ T`. Whoever finds such a record expired (no coordinator
//! heartbeat for `txn.liveness_timeout`) recovers it:
//! 1. each in-flight write is queried under its range's **write** latch: present, or
//!    **prevented** — the key's timestamp cache is raised to `T` under the same latch, so no
//!    write of it is evaluated at or below `T` any more, and the commit condition can never
//!    become true later (a missing intent stays missing at `≤ T`). When all are present, each
//!    queried range is synced (`Replica::sync_through` of its applied index): an intent applied
//!    but not durable does not prove its write;
//! 2. under the record's range latch, the record is re-read and, only if it is still that
//!    `STAGING` record, rewritten `COMMITTED` (every write present) or `ABORTED` (one
//!    prevented), durably.
//!
//! Why this never commits something that could also be aborted: step 2 is the only place a
//! recoverer decides, and it decides against the record under its latch; the coordinator's
//! own explicit `COMMITTED` (or its final deletion) goes through the same latch and re-read.
//! `ABORTED` is written only after a write was proven missing and prevented, so the
//! coordinator cannot prove that write any more: it never reaches the implicit commit (its
//! intents are all applied before it stages, so a missing one was lost with its replica's
//! unsynced log, and the coordinator's durability proof of that range fails). `COMMITTED` is
//! written only when every write was present: the commit condition held, which is final, so
//! any other observer can only decide the same. Concurrent recoverers each query and then race
//! for the record: the first rewrite wins, the others find it no longer `STAGING`.
//!
//! The record is left in place after recovery (its intents are resolved lazily by whoever
//! meets them, against the record) until record GC resolves its writes and deletes it
//! (`crate::gc`, PD-641).

//!
//! Each step is a range request (`crate::eval`), so recovery runs from any node: the queries and
//! the decision are evaluated under the latches of the ranges' leaseholders (PD-550).

use rustegon_mvcc::{TxnId, TxnRecord, TxnStatus as RecordStatus};

use crate::{
    coordinator::Core,
    error::Result,
    eval::{RangeRequest, RangeResponse},
    fault,
    range::Range,
    txn::unexpected,
};

impl Core {
    /// Recovers the `STAGING` record of `txn_id` at `anchor` (module docs). Returns the record
    /// as it is afterwards: `COMMITTED` or `ABORTED` (decided here or by someone else), or
    /// another status if it was no longer `STAGING`; `None` once the record is gone (its
    /// coordinator finished and resolved every intent).
    ///
    /// The caller must have found the record expired; holds no latch.
    ///
    /// # Errors
    /// Storage and replica errors (nothing is decided then, or the decision was proposed and
    /// its outcome is unknown: a later recovery re-reads the record).
    pub(crate) fn recover_staging(
        &self,
        anchor: &[u8],
        txn_id: &TxnId,
    ) -> Result<Option<TxnRecord>> {
        let node = self.config.fault_node;
        let record_range = self.range_for(anchor)?;
        let Some(record) = self.get_record(anchor, txn_id)? else {
            return Ok(None);
        };
        if record.status != RecordStatus::Staging {
            return Ok(Some(record));
        }
        fault::hit("txn.recover.start", node)?;
        let staged_at = record.write_ts;
        let mut all_present = true;
        let mut queried: Vec<Range> = Vec::new();
        for write in &record.in_flight_writes {
            fault::hit("txn.recover.before_query_intent", node)?;
            let range = self.range_for(&write.key)?;
            if !queried.iter().any(|r| r.range_id() == range.range_id()) {
                queried.push(std::sync::Arc::clone(&range));
            }
            // Under the range's exclusive latch: present, or prevented (module docs).
            let req = RangeRequest::QueryIntent {
                key: write.key.clone(),
                txn_id: *txn_id,
                epoch: record.epoch,
                seq: write.seq,
                staged_at,
            };
            let present = match self.eval(&range, &req)? {
                RangeResponse::Present(present) => present,
                other => return Err(unexpected(&other)),
            };
            if !present {
                fault::hit("txn.recover.after_prevent", node)?;
                all_present = false;
                break;
            }
            fault::hit("txn.recover.after_query_intent", node)?;
        }
        if all_present {
            // An applied intent may not be durable yet (its coordinator died before proving
            // it, `txn/parallel.rs` step 4): make every one durable before the record says
            // COMMITTED, or a power loss could keep the decision and lose a write.
            for range in &queried {
                match self.eval(range, &RangeRequest::Sync)? {
                    RangeResponse::Done => {}
                    other => return Err(unexpected(&other)),
                }
            }
        }
        fault::hit("txn.recover.before_decide", node)?;
        let req = RangeRequest::DecideRecord {
            anchor: anchor.to_vec(),
            txn_id: *txn_id,
            staged_at,
            commit: all_present,
        };
        let decided = match self.eval(&record_range, &req)? {
            RangeResponse::Record(record) => record,
            other => return Err(unexpected(&other)),
        };
        if let Some(current) = &decided
            && current.status != RecordStatus::Staging
        {
            fault::hit("txn.recover.after_decide", node)?;
            tracing::info!(txn = ?txn_id, status = ?current.status, "staging record recovered");
        }
        Ok(decided)
    }
}
