// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Buffered writes: one command per statement and range instead of one per key (ADR-056;
//! PD-820 (e); NFR-PERF-003/004).
//!
//! After [`Txn::buffer_writes`] a value or a tombstone written stays here until something needs
//! it in its range; [`Txn::flush_writes`] then sends all of them, one command per range (at
//! most [`COMMAND_BYTES`] each). A transaction that commits with every write of it still here,
//! all in one range, commits by the writes themselves ([`RangeRequest::CommitWrites`]).
//!
//! # Why nobody can tell
//! - *The transaction itself.* A key written is read from the buffer; a scan over a buffered
//!   key, a read-modify-write of one and a merge operand on one send the buffer first. A
//!   buffered write has its sequence number from the start, so a rollback to a savepoint drops
//!   exactly the writes after it; a second write of a key from before the last savepoint sends
//!   the first one, or the rollback could not bring it back.
//! - *The others.* Until it is sent a write is no lock: another transaction may write the key
//!   and commit. That is the order "the other one first", which the checks of a write make
//!   sound whenever it is evaluated: the timestamp cache, the newest version, foreign intents,
//!   first-committer-wins, and the refresh of the reads at the commit. What the write was
//!   computed from was read, hence registered, before it was buffered.
//! - *The client.* Whoever turns buffering on inside a longer transaction flushes at the end
//!   of the statement, whose answer therefore still says that the writes hold their keys.

use rustegon_common::ErrorCode;
use rustegon_mvcc::{TxnMeta, TxnStatus as RecordStatus, VersionValue};

use super::{Phase, Txn, commit::CommitFailure, ops::Step};
use crate::{
    config::Isolation,
    conflict::Access,
    error::{Result, TxnError},
    eval::{RangeRequest, WriteRequest},
    range::Range,
    registry::Status,
};

/// Bytes of keys and values after which a command takes no further write (a larger single one
/// goes alone): what a follower receives, logs and applies in one piece (replication.md §2).
const COMMAND_BYTES: usize = 1 << 20;

/// A write not sent yet.
#[derive(Debug, Clone)]
pub(super) struct Buffered {
    value: VersionValue,
    seq: u32,
}

fn size(key: &[u8], value: &VersionValue) -> usize {
    let value = match value {
        VersionValue::Value(v) | VersionValue::MergeOperand(v) => v.len(),
        VersionValue::Tombstone => 0,
    };
    key.len() + value
}

/// Whether `e` is a leaseholder of an older version refusing a request kind it does not know:
/// it could not read the frame (`RGN-5002`, `wire.rs`), so it evaluated nothing. A leaseholder
/// that found its own storage corrupt answers the same code, before proposing: the writes sent
/// one by one then meet that error again.
fn not_understood(e: &TxnError) -> bool {
    e.code() == ErrorCode::StorageCorruption
}

impl Txn {
    /// Buffers the writes from now on (module docs). Without a [`Txn::flush_writes`] they
    /// leave at the commit at the latest.
    pub fn buffer_writes(&mut self) {
        self.buffering = true;
    }

    /// Sends the buffered writes.
    ///
    /// # Errors
    /// As [`Txn::put`] for each of them.
    pub fn flush_writes(&mut self) -> Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let sent = super::ops::rerouted(|| self.flush_unsettled());
        self.settle_all(sent)
    }

    /// Sends the buffer if it holds a key of `[start, end)` (`end` empty: `start` alone).
    pub(super) fn flush_for(&mut self, start: &[u8], end: &[u8]) -> Result<()> {
        let hit = if end.is_empty() {
            self.buffer.contains_key(start)
        } else {
            let first = self.buffer.range(start.to_vec()..).next();
            first.is_some_and(|(key, _)| key.as_slice() < end)
        };
        if hit { self.flush_writes() } else { Ok(()) }
    }

    /// What is buffered at `key`: a value or a tombstone.
    pub(super) fn buffered(&self, key: &[u8]) -> Option<&VersionValue> {
        self.buffer.get(key).map(|b| &b.value)
    }

    /// Whether a buffered key starts with `prefix`.
    pub(super) fn buffered_under(&self, prefix: &[u8]) -> bool {
        let first = self.buffer.range(prefix.to_vec()..).next();
        first.is_some_and(|(key, _)| key.starts_with(prefix))
    }

    /// Buffers `value` at `key`, or `false`: the caller sends it.
    pub(super) fn buffer_write(&mut self, key: &[u8], value: &VersionValue) -> Result<bool> {
        if !self.buffering {
            return Ok(false);
        }
        if matches!(value, VersionValue::MergeOperand(_)) {
            self.flush_for(key, &[])?;
            return Ok(false);
        }
        // The value a rollback to the last savepoint must bring back leaves first.
        let last = self.savepoints.last().map(|(_, seq)| *seq);
        if self.buffer.get(key).is_some_and(|b| last >= Some(b.seq)) {
            self.flush_writes()?;
        }
        self.check_active()?;
        self.check_writable()?;
        if self.options.isolation == Isolation::ReadCommitted {
            self.statement_read_ts();
        }
        let write_bytes = match self.charge_write(key, value) {
            Ok(bytes) => bytes,
            Err(step) => {
                self.handle_step(step, Access::Write)?;
                return Ok(false);
            }
        };
        let seq = self.next_seq(self.seq)?;
        let value = value.clone();
        self.buffer.insert(key.to_vec(), Buffered { value, seq });
        self.seq = seq;
        self.write_bytes = write_bytes;
        Ok(true)
    }

    /// Forgets the buffered writes after sequence number `since`.
    pub(super) fn drop_buffered_since(&mut self, since: u32) {
        self.buffer.retain(|_, b| b.seq <= since);
    }

    pub(super) fn flush_unsettled(&mut self) -> Result<()> {
        self.check_active()?;
        self.keep_record_fresh()?;
        while let Some((range, keys)) = self.next_command()? {
            let step = self.send(&range, &keys)?;
            self.handle_step(step, Access::Write)?;
        }
        Ok(())
    }

    /// The next keys to send and their range: neighbours in one range, up to the size of a
    /// command. The first command of a transaction holds its first write, whose key is the
    /// anchor: the record goes with it (transaction-management.md §3).
    fn next_command(&self) -> Result<Option<(Range, Vec<Vec<u8>>)>> {
        let lead = match &self.anchor {
            None => self.buffer.iter().min_by_key(|(_, b)| b.seq),
            Some(_) => self.buffer.iter().next(),
        };
        let Some((lead, first)) = lead else {
            return Ok(None);
        };
        let range = self.core.range_for(lead)?;
        let mut bytes = size(lead, &first.value);
        let mut keys = vec![lead.clone()];
        let after = (
            std::ops::Bound::Excluded(lead.clone()),
            std::ops::Bound::Unbounded,
        );
        let before = self.buffer.range(..lead.clone()).rev();
        // The keys of a range are neighbours: the first one of another range ends a direction.
        for (key, b) in self.buffer.range(after) {
            bytes += size(key, &b.value);
            if !self.fits(bytes, &range, key)? {
                break;
            }
            keys.push(key.clone());
        }
        for (key, b) in before {
            bytes += size(key, &b.value);
            if !self.fits(bytes, &range, key)? {
                break;
            }
            keys.push(key.clone());
        }
        Ok(Some((range, keys)))
    }

    fn fits(&self, bytes: usize, range: &Range, key: &[u8]) -> Result<bool> {
        Ok(!self.one_by_one
            && bytes <= COMMAND_BYTES
            && self.core.range_for(key)?.range_id() == range.range_id())
    }

    /// Sends the buffered writes `keys`, all in `range`, as one command (`ops.rs` "Writes").
    fn send(&mut self, range: &Range, keys: &[Vec<u8>]) -> Result<Step<()>> {
        let floor = {
            let mut st = self.shared.lock();
            if st.status != Status::Pending {
                return Ok(Step::Inactive);
            }
            // Before anything is sent (PD-063, `prepare_write`).
            st.has_intents = true;
            st.write_ts.max(self.read_ts)
        };
        let anchor = self.anchor.clone().unwrap_or_else(|| keys[0].clone());
        let mut writes = Vec::with_capacity(keys.len());
        for key in keys {
            let Some(b) = self.buffer.get(key) else {
                return Err(TxnError::Internal("a write left the buffer".into()));
            };
            let first = self.anchor.is_none() && *key == anchor;
            writes.push(WriteRequest {
                key: key.clone(),
                value: b.value.clone(),
                meta: TxnMeta {
                    txn_id: self.shared.id,
                    epoch: self.epoch,
                    write_ts: floor,
                    seq: b.seq,
                    anchor_key: anchor.clone(),
                    ignored_seq_ranges: self.ignored.clone(),
                },
                snapshot_read_ts: (self.options.isolation == Isolation::Snapshot)
                    .then_some(self.read_ts),
                record: first.then(|| self.record(RecordStatus::Pending)),
                strict: None,
            });
        }
        let alone = writes.len() == 1;
        let req = match writes.pop() {
            Some(write) if alone => RangeRequest::Write(write),
            last => {
                writes.extend(last);
                RangeRequest::WriteBatch(writes)
            }
        };
        let resp = range.eval(&req, &self.core.config);
        if let Err(e) = &resp
            && !alone
            && not_understood(e)
        {
            // The caller's loop sends them again, one by one.
            self.one_by_one = true;
            return Ok(Step::Done(()));
        }
        self.after_write(range.range_id(), resp, |txn| {
            for key in keys {
                txn.buffer.remove(key);
                txn.writes.insert(key.clone());
            }
            txn.anchor = Some(anchor.clone());
        })
    }

    /// Commits a transaction whose every write is still here, all in one range and in one
    /// command, by the writes themselves (module docs). `None`: it has to write intents.
    pub(super) fn commit_buffered(&mut self) -> Result<Option<rustegon_mvcc::Timestamp>> {
        if self.one_by_one || self.anchor.is_some() || !self.writes.is_empty() {
            return Ok(None);
        }
        loop {
            let Some((range, keys)) = self.next_command()? else {
                return Ok(None);
            };
            if keys.len() != self.buffer.len() {
                return Ok(None);
            }
            let writes: Vec<_> = keys
                .iter()
                .filter_map(|key| Some((key.clone(), self.buffer.get(key)?.value.clone())))
                .collect();
            let committed = self.one_phase(&range, &keys[0], Some(&writes));
            match committed {
                Ok(commit_ts) => {
                    self.writes.extend(keys);
                    return Ok(Some(commit_ts));
                }
                Err(CommitFailure::Blocked(intents)) => {
                    self.wait_conflicts(&intents, Access::Write)?;
                }
                Err(CommitFailure::WriteIntents) => return Ok(None),
                Err(CommitFailure::Other(e)) if not_understood(&e) => {
                    self.one_by_one = true;
                    return Ok(None);
                }
                Err(failure) => {
                    if matches!(failure, CommitFailure::Ambiguous(_)) {
                        // It may have written them: a schema change drains them (ADR-046).
                        self.anchor = keys.first().cloned();
                        self.writes.extend(keys);
                    }
                    return self.commit_failed(failure).map(Some);
                }
            }
        }
    }

    /// The write-write conflict of SNAPSHOT: the transaction must restart.
    pub(super) fn snapshot_conflict(&mut self, existing: rustegon_mvcc::Timestamp) -> TxnError {
        self.phase = Phase::RestartRequired;
        self.core
            .stats
            .restarted(crate::stats::RestartReason::WriteConflict);
        TxnError::Conflict(format!(
            "SNAPSHOT write-write conflict: key committed at {existing} after the read \
             timestamp {}",
            self.read_ts
        ))
    }
}
