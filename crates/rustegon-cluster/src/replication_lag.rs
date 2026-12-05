// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Replication lag of a range's followers, as its leader sees it (replication.md §7,
//! TC-REP-010…013, PD-350), and the one module of this crate that names metrics
//! (coding-standards.md §3.6, system-overview.md §7).
//!
//! All three lags are computed on the leader from what Raft already tells it, the match index
//! of each follower: nothing is added to the wire. A follower applies an entry once it holds
//! it and learned that it is committed, so the match index bounds what it applied.

use std::{collections::VecDeque, time::Duration};

use rustegon_mvcc::RangeAppliedState;

use crate::raft_replica::RaftStore;

/// Mandatory (system-overview.md §7): time lag of a follower, gauge, seconds.
pub const LAG_SECONDS: &str = "rustegon_range_replication_lag_seconds";
/// Entries of the leader's log a follower does not hold yet (gauge).
pub const MATCH_LAG_ENTRIES: &str = "rustegon_range_replication_match_lag_entries";
/// Entries the leader applied that a follower does not hold, so cannot have applied (gauge).
pub const APPLIED_LAG_ENTRIES: &str = "rustegon_range_replication_applied_lag_entries";

/// Points of [`LagHistory`] kept per range: 16 bytes each. A follower further behind than the
/// oldest point is reported with that point's time lag, a lower bound.
const HISTORY_POINTS: usize = 4096;

/// The lag of one follower (voter or learner) of a range, on the range's leader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FollowerLag {
    /// The follower's replica id.
    pub replica: u64,
    /// The leader's last log index minus the follower's match index.
    pub match_lag_entries: u64,
    /// The leader's applied index minus the follower's match index (0 when the follower holds
    /// every entry the leader applied).
    pub applied_lag_entries: u64,
    /// HLC wall time of the last command the leader applied minus that of the last command at
    /// or below the follower's match index; zero when `applied_lag_entries` is 0.
    pub time_lag: Duration,
}

/// The log positions at which a range's `max_ts` moved, oldest first: what the time lag of a
/// follower at a given match index is read from.
#[derive(Debug, Default)]
pub(crate) struct LagHistory {
    /// `(applied index, wall time of max_ts in ns)`, both increasing.
    points: VecDeque<(u64, u64)>,
}

impl LagHistory {
    /// Forgets everything before `state` (an open, an installed snapshot).
    pub(crate) fn reset(&mut self, state: &RangeAppliedState) {
        self.points.clear();
        self.points
            .push_back((state.applied_index, state.max_ts.wall));
    }

    /// Remembers `state` if its `max_ts` moved (empty and membership entries leave it alone).
    pub(crate) fn record(&mut self, state: &RangeAppliedState) {
        if self
            .points
            .back()
            .is_none_or(|(_, wall)| *wall < state.max_ts.wall)
        {
            if self.points.len() == HISTORY_POINTS {
                self.points.pop_front();
            }
            self.points
                .push_back((state.applied_index, state.max_ts.wall));
        }
    }

    /// The wall time of `max_ts` once the entry at `index` was applied (the oldest point for
    /// an index before the history).
    fn wall_at(&self, index: u64) -> Option<u64> {
        let after = self.points.partition_point(|(at, _)| *at <= index);
        self.points
            .get(after.saturating_sub(1))
            .map(|(_, wall)| *wall)
    }

    /// The lag of each follower in `matches` (`(replica, match index)`) on a leader whose log
    /// ends at `last_index` and whose applied state is `state`.
    pub(crate) fn lags(
        &self,
        state: &RangeAppliedState,
        last_index: u64,
        matches: &[(u64, u64)],
    ) -> Vec<FollowerLag> {
        matches
            .iter()
            .map(|&(replica, matched)| {
                let applied_lag_entries = state.applied_index.saturating_sub(matched);
                let behind = if applied_lag_entries == 0 {
                    0
                } else {
                    let wall = self.wall_at(matched).unwrap_or(state.max_ts.wall);
                    state.max_ts.wall.saturating_sub(wall)
                };
                FollowerLag {
                    replica,
                    match_lag_entries: last_index.saturating_sub(matched),
                    applied_lag_entries,
                    time_lag: Duration::from_nanos(behind),
                }
            })
            .collect()
    }
}

/// One sample of a lag family, with its `range` and `replica` labels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LagSample {
    /// The family ([`LAG_SECONDS`], [`MATCH_LAG_ENTRIES`] or [`APPLIED_LAG_ENTRIES`]).
    pub name: &'static str,
    /// The range.
    pub range_id: u64,
    /// The follower.
    pub replica: u64,
    /// The gauge's value.
    pub value: f64,
}

/// The lag gauges of every follower of every range `store` leads, family by family. A node
/// that leads nothing exports no sample: a follower does not know the others' positions.
#[must_use]
// Entry counts stay far below 2^53.
#[allow(clippy::cast_precision_loss)]
pub fn samples(store: &RaftStore) -> Vec<LagSample> {
    let lags = store.replication_lag();
    let family = |name, value: fn(&FollowerLag) -> f64| {
        lags.iter().map(move |(range_id, lag)| LagSample {
            name,
            range_id: *range_id,
            replica: lag.replica,
            value: value(lag),
        })
    };
    family(LAG_SECONDS, |l| l.time_lag.as_secs_f64())
        .chain(family(MATCH_LAG_ENTRIES, |l| l.match_lag_entries as f64))
        .chain(family(APPLIED_LAG_ENTRIES, |l| {
            l.applied_lag_entries as f64
        }))
        .collect()
}

#[cfg(test)]
mod tests {
    use rustegon_mvcc::Timestamp;

    use super::*;

    fn state(applied_index: u64, wall: u64) -> RangeAppliedState {
        RangeAppliedState {
            range_id: 1,
            applied_index,
            applied_term: 1,
            max_ts: Timestamp::new(wall, 0),
        }
    }

    #[test]
    fn tc_rep_012_time_lag_is_read_at_the_follower_match_index() {
        let mut history = LagHistory::default();
        history.reset(&state(0, 0));
        history.record(&state(1, 1_000));
        // An empty entry: `max_ts` did not move, no point.
        history.record(&state(2, 1_000));
        history.record(&state(3, 5_000));
        history.record(&state(4, 9_000));
        let lags = history.lags(&state(4, 9_000), 6, &[(2, 4), (3, 2), (4, 0), (5, 6)]);
        let lag = |i: usize| {
            (
                lags[i].match_lag_entries,
                lags[i].applied_lag_entries,
                lags[i].time_lag,
            )
        };
        assert_eq!(lag(0), (2, 0, Duration::ZERO));
        assert_eq!(lag(1), (4, 2, Duration::from_nanos(8_000)));
        assert_eq!(lag(2), (6, 4, Duration::from_nanos(9_000)));
        // Ahead of the applied index (entries not yet committed): no lag.
        assert_eq!(lag(3), (0, 0, Duration::ZERO));
    }

    #[test]
    fn tc_rep_012_history_is_bounded_and_older_followers_get_a_lower_bound() {
        let mut history = LagHistory::default();
        history.reset(&state(0, 0));
        let n = HISTORY_POINTS as u64 + 10;
        for i in 1..=n {
            history.record(&state(i, i * 10));
        }
        assert_eq!(history.points.len(), HISTORY_POINTS);
        let oldest = history.points[0];
        let lags = history.lags(&state(n, n * 10), n, &[(2, 3)]);
        assert_eq!(
            lags[0].time_lag,
            Duration::from_nanos(n * 10 - oldest.1),
            "the oldest remembered point bounds the lag from below"
        );
        assert!(lags[0].time_lag < Duration::from_nanos(n * 10 - 30));
    }
}
