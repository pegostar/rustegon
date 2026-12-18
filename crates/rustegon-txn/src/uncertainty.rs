// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Read uncertainty intervals (transaction-management.md §1.1, §3 "MVCC operations", §4.2;
//! consistency.md §6; PD-452, PD-510; TC-TXN-009).
//!
//! # Why
//! Timestamps come from each node's HLC, and the nodes' physical clocks may differ by up to
//! `max_clock_offset` (`cluster.max_clock_offset_ms`; the offset monitor stops a node beyond
//! it). A transaction T2 that starts after T1's commit was acknowledged must observe T1 (the
//! real-time guarantee of §4.2), but if T1 committed on a node whose clock runs ahead, its
//! commit timestamp may be *above* T2's read timestamp: an ordinary MVCC read at `read_ts`
//! would miss it (a stale read). Nothing at read time tells such a version apart from one
//! written after T2 started, which T2 may legitimately miss. So a committed version in
//! `(read_ts, read_ts + max_clock_offset]` is **uncertain**: the reader restarts at a
//! timestamp where the version is visible (`rustegon-mvcc` reports it as
//! `ReadWithinUncertainty`). A version above the window was written after T2 started whatever
//! the skew within the bound, so it is never uncertain; commit-wait is not needed.
//!
//! # The limit
//! - **Global limit** = the transaction's first read timestamp + `max_clock_offset`, fixed for
//!   its life: a restart reads higher but keeps the limit, so restarts stop once the read
//!   timestamp passed it (each restart moves strictly above the uncertain version). A
//!   READ COMMITTED statement takes its own fresh timestamp and so its own limit.
//! - **Observed timestamp** (consistency.md §6 "only once per node"): the HLC reading of the
//!   node evaluating the read, taken when the transaction started there. Every commit that
//!   node acknowledged before that reading has a timestamp at or below it (each timestamp
//!   written is merged into the HLC before the write is acknowledged, §13 "Real time"); a
//!   version above it was written after the transaction started, never uncertain. The
//!   coordinator evaluates on its local ranges only (wave 1), so its one observed timestamp is
//!   its own start (PD-510); a per-node map arrives with remote evaluation.
//! - **Lease start**: the observed timestamp only covers what *this* node acknowledged while
//!   it held the lease. Versions written under an earlier lease, by another node and its clock,
//!   are all below the current lease's start (a lease starts at or above the previous one's
//!   expiration, and a holder writes only below its expiration, replication.md §4). So the
//!   observed timestamp is raised to the lease start: a transaction that began before this node
//!   took the lease still sees the previous holder's uncertain versions as uncertain.
//! - A read served **without a lease** (local reads), or by a replica that knows no lease
//!   start ([`Timestamp::MIN`]: a store without leases, a single node), uses the global limit.
//!
//! The local limit is `min(global, max(observed, lease start))`, never below `read_ts`. With
//! `max_clock_offset = 0` (single node) it is `read_ts`: no uncertainty, as before (§1.1).
//!
//! Foreign intents at or below the limit are conflicts (`rustegon-mvcc` read rule 1) and are
//! waited for or pushed as before: a pending intent belongs to a transaction that had not
//! committed when the read met it, so a point reader may still read past it once pushed.

use std::time::Duration;

use rustegon_mvcc::Timestamp;

/// The uncertainty interval of a transaction epoch or a READ COMMITTED statement (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uncertainty {
    /// `start + max_clock_offset`: no version above it can precede the start in real time.
    pub(crate) global_limit: Timestamp,
    /// The HLC reading of the evaluating node at the start (its observed timestamp).
    pub(crate) observed: Timestamp,
}

impl Uncertainty {
    /// The interval of a transaction (or statement) that took `start` from the HLC of the node
    /// evaluating its reads.
    pub(crate) fn new(start: Timestamp, max_clock_offset: Duration) -> Self {
        let offset = u64::try_from(max_clock_offset.as_nanos()).unwrap_or(u64::MAX);
        Self {
            global_limit: Timestamp::new(start.wall.saturating_add(offset), start.logical),
            observed: start,
        }
    }

    /// The interval evaluated on another node than the one whose HLC the start came from: the
    /// observed timestamp is that node's reading, which bounds nothing on the evaluating node
    /// (consistency.md §6), so the whole window applies (PD-554).
    #[must_use]
    pub(crate) fn without_observed(self) -> Self {
        Self {
            observed: Timestamp::MAX,
            ..self
        }
    }

    /// The upper end of the uncertainty interval of a read at `read_ts` served under a lease
    /// starting at `lease_start` (`None`: served without a lease). Never below `read_ts`.
    pub(crate) fn limit(&self, read_ts: Timestamp, lease_start: Option<Timestamp>) -> Timestamp {
        let local = match lease_start {
            // Only versions above both the node's observed timestamp and the start of the lease
            // it serves under may have been written after the start (module docs).
            Some(start) if start > Timestamp::MIN => self.observed.max(start),
            // No lease to bound what other nodes wrote: the whole window.
            _ => self.global_limit,
        };
        self.global_limit.min(local).max(read_ts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    fn ts(ms: u64) -> Timestamp {
        Timestamp::new(ms * MS, 0)
    }

    #[test]
    fn pd_554_remote_reads_use_the_whole_window() {
        let u = Uncertainty::new(ts(1000), Duration::from_millis(500)).without_observed();
        // An older lease no longer lowers the limit: the start was not the evaluating node's.
        assert_eq!(u.limit(ts(1000), Some(ts(900))), ts(1500));
        assert_eq!(u.limit(ts(1600), Some(ts(900))), ts(1600));
    }

    #[test]
    fn tc_txn_009_zero_offset_means_no_uncertainty() {
        let u = Uncertainty::new(ts(1000), Duration::ZERO);
        assert_eq!(u.limit(ts(1000), None), ts(1000));
        assert_eq!(u.limit(ts(1000), Some(ts(2000))), ts(1000));
        assert_eq!(u.limit(ts(1500), Some(Timestamp::MIN)), ts(1500));
    }

    #[test]
    fn tc_txn_009_observed_timestamp_lowers_the_limit_under_an_older_lease() {
        let u = Uncertainty::new(ts(1000), Duration::from_millis(500));
        // The lease started before the transaction: only what this node wrote after the
        // start can be above it, and that is never uncertain.
        assert_eq!(u.limit(ts(1000), Some(ts(900))), ts(1000));
    }

    #[test]
    fn tc_txn_009_a_lease_newer_than_the_start_reopens_the_window_up_to_its_start() {
        let u = Uncertainty::new(ts(1000), Duration::from_millis(500));
        assert_eq!(u.limit(ts(1000), Some(ts(1200))), ts(1200));
        // Capped by the global limit.
        assert_eq!(u.limit(ts(1000), Some(ts(2000))), ts(1500));
    }

    #[test]
    fn tc_txn_009_unfenced_or_leaseless_reads_use_the_global_limit() {
        let u = Uncertainty::new(ts(1000), Duration::from_millis(500));
        assert_eq!(u.limit(ts(1000), None), ts(1500));
        assert_eq!(u.limit(ts(1000), Some(Timestamp::MIN)), ts(1500));
    }

    #[test]
    fn tc_txn_009_restarts_keep_the_global_limit_and_stop_past_it() {
        let u = Uncertainty::new(ts(1000), Duration::from_millis(500));
        assert_eq!(u.limit(ts(1300), None), ts(1500));
        // A read timestamp past the global limit has no uncertainty left.
        assert_eq!(u.limit(ts(1600), None), ts(1600));
    }
}
