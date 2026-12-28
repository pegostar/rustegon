// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The interactive transactions open on the cluster, and killing them (FR-TXN-010,
//! transactions.md §7; DEC-063, PD-800).
//!
//! Each node knows the transactions begun on it ([`OpenTxns`]) and answers for them to the
//! other members (`rustegon_txn::TxnAdmin`); [`EmbeddedDb::list_transactions`] and
//! [`EmbeddedDb::kill_transaction`] ask every member and name those that did not answer. The
//! index usage counters, also kept per node, travel the same way (FR-IDX-004, PD-803).

use std::{
    collections::HashMap,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak},
    time::Duration,
};

use rustegon_common::Error;
use rustegon_mvcc::TxnId;
use rustegon_query::stats::{IndexUsage, IndexUsageRegistry};
use rustegon_txn::{
    IndexUse, Isolation, KillOutcome, QueryInfo, TxnAdmin, TxnInfo, admin,
    registry::{Status, TxnShared},
};

use super::{EmbeddedDb, interactive::Shared};

/// How long a member has to answer.
pub(super) const PEER_WAIT: Duration = Duration::from_secs(2);
/// How often, and how many times, a kill looks whether a running statement stopped (0.5 s in
/// all), so that the locks are gone when it answers; past it the statement removes them itself.
const STOP_PAUSE: Duration = Duration::from_millis(5);
const STOP_LOOKS: usize = 100;

struct Open {
    /// Dead once the handle and its cursors are gone.
    shared: Weak<Shared>,
    live: Arc<TxnShared>,
    user: Option<String>,
    label: Option<String>,
    isolation: Isolation,
}

/// What this node answers to the other members.
#[derive(Default)]
pub(super) struct OpenTxns {
    /// The interactive transactions begun here, until their handles drop.
    open: Mutex<HashMap<TxnId, Open>>,
    /// Index usage counters fed by the query executor (FR-IDX-004).
    pub(super) usage: IndexUsageRegistry,
    /// The queries running here (`embedded/running.rs`).
    pub(super) running: super::running::Running,
}

impl OpenTxns {
    fn map(&self) -> MutexGuard<'_, HashMap<TxnId, Open>> {
        // Single map operations: poison carries no information.
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn insert(
        &self,
        shared: &Arc<Shared>,
        live: Arc<TxnShared>,
        isolation: Isolation,
        user: Option<String>,
        label: Option<String>,
    ) {
        let open = Open {
            shared: Arc::downgrade(shared),
            live,
            user,
            label,
            isolation,
        };
        self.map().insert(open.live.id, open);
    }

    pub(super) fn remove(&self, id: &TxnId) {
        self.map().remove(id);
    }
}

impl TxnAdmin for OpenTxns {
    fn list(&self) -> Vec<TxnInfo> {
        let map = self.map();
        map.values()
            .filter_map(|open| {
                let st = open.live.lock();
                let committing = match st.status {
                    Status::Pending => false,
                    Status::Committing => true,
                    _ => return None,
                };
                Some(TxnInfo {
                    id: open.live.id,
                    user: open.user.clone(),
                    label: open.label.clone(),
                    isolation: open.isolation,
                    committing,
                    start_ts: open.live.start_ts,
                    read_ts: st.read_ts,
                    write_ts: st.write_ts,
                    keys_written: st.keys_written,
                    ranges: u32::try_from(st.ranges.len()).unwrap_or(u32::MAX),
                    waiting_on: st.waiting_on,
                })
            })
            .collect()
    }

    fn kill(&self, id: &TxnId, only: Option<&str>) -> KillOutcome {
        let (live, shared) = match self.map().get(id) {
            Some(open) if only.is_none() || only == open.user.as_deref() => {
                (Arc::clone(&open.live), open.shared.upgrade())
            }
            _ => return KillOutcome::Unknown,
        };
        // Decided under the state mutex, as a commit is: one of the two wins. A statement
        // waiting for a lock sees it at its next slice.
        if !live.kill() {
            return KillOutcome::TooLate;
        }
        if let Some(shared) = shared {
            // Stops a statement that is computing, then removes the locks.
            let (idle, never) = (Mutex::new(()), Condvar::new());
            for _ in 0..STOP_LOOKS {
                if shared.kill() {
                    break;
                }
                // A bounded pause: nobody notifies.
                let guard = idle.lock().unwrap_or_else(PoisonError::into_inner);
                drop(never.wait_timeout(guard, STOP_PAUSE));
            }
        }
        KillOutcome::Killed
    }

    fn queries(&self) -> Vec<QueryInfo> {
        self.running.list()
    }

    fn kill_query(&self, number: u64) -> bool {
        self.running.stop(number)
    }

    fn index_use(&self, ids: &[u32]) -> Vec<IndexUse> {
        ids.iter()
            .map(|&index_id| {
                let u = self.usage.get(index_id);
                IndexUse {
                    index_id,
                    lookups: u.lookups,
                    scans: u.scans,
                    rows: u.rows,
                    last_used_ms: u.last_used_ms.and_then(|ms| u64::try_from(ms).ok()),
                }
            })
            .collect()
    }
}

/// The open transactions of the cluster ([`EmbeddedDb::list_transactions`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TxnListing {
    /// Each with the node that began it, oldest first.
    pub transactions: Vec<(u64, TxnInfo)>,
    /// Members that did not answer: their transactions are missing.
    pub unreachable: Vec<u64>,
}

impl EmbeddedDb {
    pub(super) fn node_id(&self) -> u64 {
        self.range_transport.as_ref().map_or(1, |t| t.node_id())
    }

    /// Sends `frame` to every other member `to` chooses and decodes the answers, merging their clocks;
    /// the second list names those that gave none.
    pub(super) fn ask_members<T>(
        &self,
        frame: &[u8],
        to: impl Fn(u64) -> bool,
        decode: impl Fn(&[u8]) -> Result<(rustegon_mvcc::Timestamp, T), Error>,
    ) -> (Vec<(u64, T)>, Vec<u64>) {
        let (mut answers, mut silent) = (Vec::new(), Vec::new());
        let Some(transport) = &self.range_transport else {
            return (answers, silent);
        };
        for (node, answer) in transport.ask_members(frame, PEER_WAIT, to) {
            match answer.ok_or(None).and_then(|a| decode(&a).map_err(Some)) {
                Ok((clock, answer)) => {
                    self.coord.hlc().update(clock);
                    answers.push((node, answer));
                }
                Err(e) => {
                    tracing::debug!(node, error = ?e, "no answer to a node request");
                    silent.push(node);
                }
            }
        }
        (answers, silent)
    }

    /// The use of the indexes `ids` over every member, in their order, and the members that did
    /// not answer. Blocking, at most 2 s.
    pub(super) fn cluster_index_usage(&self, ids: &[u32]) -> (Vec<IndexUsage>, Vec<u64>) {
        let mut total: Vec<IndexUsage> =
            ids.iter().map(|&id| self.open_txns.usage.get(id)).collect();
        let frame = admin::encode_index_use(self.coord.hlc().now(), PEER_WAIT, ids.to_vec());
        let (answers, silent) = self.ask_members(&frame, |_| true, admin::decode_index_use);
        for used in answers.into_iter().flat_map(|(_, uses)| uses) {
            let Some(i) = ids.iter().position(|&id| id == used.index_id) else {
                continue;
            };
            let t = &mut total[i];
            t.lookups = t.lookups.saturating_add(used.lookups);
            t.scans = t.scans.saturating_add(used.scans);
            t.rows = t.rows.saturating_add(used.rows);
            let last = used.last_used_ms.and_then(|ms| i64::try_from(ms).ok());
            t.last_used_ms = t.last_used_ms.max(last);
        }
        (total, silent)
    }

    /// The interactive transactions open on every member (FR-TXN-010). Blocking, at most 2 s
    /// for a member that does not answer.
    #[must_use]
    pub fn list_transactions(&self) -> TxnListing {
        let frame = admin::encode_list_txns(self.coord.hlc().now(), PEER_WAIT);
        let (answers, unreachable) = self.ask_members(&frame, |_| true, admin::decode_txns);
        let own = (self.node_id(), self.open_txns.list());
        let mut transactions: Vec<(u64, TxnInfo)> = std::iter::once(own)
            .chain(answers)
            .flat_map(|(node, txns)| txns.into_iter().map(move |t| (node, t)))
            .collect();
        transactions.sort_by_key(|(_, t)| (t.start_ts, t.id));
        TxnListing {
            transactions,
            unreachable,
        }
    }

    /// Kills transaction `id`, whichever member holds it (FR-TXN-010); with `only`, just if
    /// that principal began it. Also returns the members that did not answer, when no other
    /// held it. Blocking.
    #[must_use]
    pub fn kill_transaction(&self, id: &TxnId, only: Option<&str>) -> (KillOutcome, Vec<u64>) {
        let own = self.open_txns.kill(id, only);
        if own != KillOutcome::Unknown {
            return (own, Vec::new());
        }
        let frame = admin::encode_kill_txn(self.coord.hlc().now(), PEER_WAIT, id, only);
        let (answers, silent) = self.ask_members(&frame, |_| true, admin::decode_killed);
        let held = answers
            .into_iter()
            .map(|(_, outcome)| outcome)
            .find(|outcome| *outcome != KillOutcome::Unknown);
        held.map_or((KillOutcome::Unknown, silent), |outcome| {
            (outcome, Vec::new())
        })
    }
}
