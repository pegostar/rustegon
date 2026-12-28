// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The queries running on the cluster, and stopping them (`SHOW QUERIES`, `KILL QUERY`;
//! query-language.md §11, FR-QL-008, DEC-065, PD-805).
//!
//! The server registers a statement for as long as it runs, a read query until its cursor
//! closes ([`EmbeddedDb::register_query`]). Stopping one sets a flag of its interrupt: it ends
//! with `RGN-5005` within one operator batch or one slice of a lock wait. Who may stop what is
//! the server's business.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use rustegon_mvcc::TxnId;
use rustegon_query::{Statement, print_statement};
use rustegon_txn::{QueryInfo, admin};

use super::{
    EmbeddedDb, NANOS_PER_MILLI,
    open_txns::{OpenTxns, PEER_WAIT},
};

/// Longest statement text listed, in bytes.
const MAX_TEXT: usize = 4096;

struct Entry {
    user: Option<String>,
    database: String,
    /// Printed only when listed.
    statement: Arc<Statement>,
    start_ms: u64,
    txn: Option<TxnId>,
    stop: Arc<AtomicBool>,
}

/// The queries running on this node.
#[derive(Default)]
pub(super) struct Running {
    queries: Mutex<HashMap<u64, Entry>>,
    last: AtomicU64,
}

impl Running {
    fn map(&self) -> MutexGuard<'_, HashMap<u64, Entry>> {
        // Single map operations: poison carries no information.
        self.queries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn list(&self) -> Vec<QueryInfo> {
        // The texts are printed after the lock, which every statement takes, is released.
        let (mut infos, mut statements) = (Vec::new(), Vec::new());
        for (&number, e) in self.map().iter() {
            statements.push(Arc::clone(&e.statement));
            infos.push(QueryInfo {
                number,
                user: e.user.clone(),
                database: e.database.clone(),
                statement: String::new(),
                start_ms: e.start_ms,
                txn: e.txn,
            });
        }
        for (info, statement) in infos.iter_mut().zip(statements) {
            info.statement = print_statement(&statement);
            let end = info.statement.floor_char_boundary(MAX_TEXT);
            info.statement.truncate(end);
        }
        infos
    }

    pub(super) fn stop(&self, number: u64) -> bool {
        self.map()
            .get(&number)
            // Relaxed: the flag carries no data.
            .map(|entry| entry.stop.store(true, Ordering::Relaxed))
            .is_some()
    }
}

/// A registered query; dropped when it ends.
pub struct RunningQuery {
    node: Arc<OpenTxns>,
    number: u64,
    stop: Arc<AtomicBool>,
}

impl std::fmt::Debug for RunningQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningQuery")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

impl RunningQuery {
    /// Set once the query must stop: a flag for its interrupt.
    #[must_use]
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }
}

impl Drop for RunningQuery {
    fn drop(&mut self) {
        self.node.running.map().remove(&self.number);
    }
}

/// The running queries of the cluster ([`EmbeddedDb::list_queries`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryListing {
    /// Each with the node that runs it, oldest first.
    pub queries: Vec<(u64, QueryInfo)>,
    /// Members that did not answer: their queries are missing.
    pub unreachable: Vec<u64>,
}

impl EmbeddedDb {
    /// Registers a statement that starts now on session database `database`.
    #[must_use]
    pub fn register_query(
        &self,
        user: Option<String>,
        database: &str,
        statement: Arc<Statement>,
        txn: Option<TxnId>,
    ) -> RunningQuery {
        let start_ms = self.coord.hlc().now().wall / NANOS_PER_MILLI;
        let running = &self.open_txns.running;
        // Never below the clock, so that a number noted before a restart names nothing after it.
        let after = |last: u64| last.saturating_add(1).max(start_ms);
        let number = running
            .last
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                Some(after(last))
            })
            .map_or(start_ms, after);
        let stop = Arc::new(AtomicBool::new(false));
        let entry = Entry {
            user,
            database: database.to_owned(),
            statement,
            start_ms,
            txn,
            stop: Arc::clone(&stop),
        };
        running.map().insert(number, entry);
        RunningQuery {
            node: Arc::clone(&self.open_txns),
            number,
            stop,
        }
    }

    /// The queries running on every member. Blocking, at most 2 s for a member that does not
    /// answer.
    #[must_use]
    pub fn list_queries(&self) -> QueryListing {
        let frame = admin::encode_list_queries(self.coord.hlc().now(), PEER_WAIT);
        let (answers, unreachable) = self.ask_members(&frame, |_| true, admin::decode_queries);
        let own = (self.node_id(), self.open_txns.running.list());
        let mut queries: Vec<(u64, QueryInfo)> = std::iter::once(own)
            .chain(answers)
            .flat_map(|(node, queries)| queries.into_iter().map(move |q| (node, q)))
            .collect();
        queries.sort_by_key(|(node, q)| (q.start_ms, *node, q.number));
        QueryListing {
            queries,
            unreachable,
        }
    }

    /// Tells query `number` of member `node` to stop; `false` if it no longer runs, or the
    /// member does not answer. Blocking.
    #[must_use]
    pub fn kill_query(&self, node: u64, number: u64) -> bool {
        if node == self.node_id() {
            return self.open_txns.running.stop(number);
        }
        let frame = admin::encode_kill_query(self.coord.hlc().now(), PEER_WAIT, number);
        let (answers, _) = self.ask_members(&frame, |n| n == node, admin::decode_query_stopped);
        answers.into_iter().any(|(_, stopped)| stopped)
    }
}
