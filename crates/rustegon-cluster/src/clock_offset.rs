// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The clock offset monitor (consistency.md §6, transaction-management.md §1; DEC-034, PD-361,
//! PD-410; TC-TXN-009).
//!
//! Leases make the clock bound `cluster.max_clock_offset_ms` load-bearing: a leaseholder whose
//! clock runs more than the bound behind a new holder's can serve a stale read (replication.md
//! §4 "Clocks"). The monitor detects such a node and takes it out before the bound is reached.
//!
//! **Measurement.** Every [`MONITOR_INTERVAL`] the node sends each peer a clock ping on the peer
//! transport carrying its monotonic and physical clocks; the peer answers with a pong echoing
//! them and adding its physical clock read when the ping arrived ([`ClockProbe`]). With `rtt`
//! the round trip on the pinging node's monotonic clock, the peer's reading was taken somewhere
//! in `[origin_wall, origin_wall + rtt]` of this node's physical time, so
//! `offset = peer_wall − (origin_wall + rtt / 2)` is the peer's offset with an **error bound of
//! `rtt / 2`** (whatever the asymmetry of the two directions). A sample whose round trip
//! exceeds half the bound is discarded ([`OffsetMonitor::max_rtt`]): its error alone would eat
//! a quarter of the bound. Samples older than [`SAMPLE_TTL`] no longer count.
//!
//! **Verdict.** A peer is *beyond* when `|offset| + error > 0.8 × max_clock_offset`: the error
//! counts against the node (conservative: a true offset that may be past the threshold counts
//! as past it). The node is **out of bound** when the peers beyond are a strict majority of the
//! peers with a fresh sample: its clock disagrees with most of the clocks it can see. A single
//! bad peer among two is a minority and shuts nothing down (that peer finds itself out of
//! bound instead). With one peer measured, the two nodes cannot tell which clock is wrong and
//! both stop (safety over availability). No fresh sample, no verdict.
//!
//! **Action.** An out-of-bound node fences its store first ([`RaftStore::fence_clock`]: no lease
//! read, proposal, lease acquisition or extension from then on), logs critically with the
//! measurements (`clock offset exceeded`, cluster-deployment.md §6) and ends the run of
//! [`run_offset_monitor`], whose caller shuts the process down. The monitor has no setting to
//! disable it: in cluster mode it always runs.

use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

use rustegon_raft::wire::ClockProbe;
use rustegon_sim_api::Clock;
use tracing::{error, warn};

use crate::{peer::PeerTransport, raft_replica::RaftStore};

/// Period of the probes and of the verdict (transaction-management.md §1: every 1 s).
pub const MONITOR_INTERVAL: Duration = Duration::from_secs(1);
/// A sample older than this does not count: five probe rounds, so a few lost probes do not blind
/// the monitor, while a peer that went away stops counting quickly.
pub const SAMPLE_TTL: Duration = Duration::from_secs(5);

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// A clock's physical time in nanoseconds since the Unix epoch (0 before it).
#[must_use]
pub fn wall_nanos(clock: &dyn Clock) -> u64 {
    clock.wall().duration_since(UNIX_EPOCH).map_or(0, nanos)
}

/// One measurement of a peer's clock (module docs, "Measurement").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// The peer's physical clock minus this node's, in nanoseconds.
    pub offset_ns: i64,
    /// Half the round trip: the true offset lies within `offset_ns ± error_ns`.
    pub error_ns: u64,
    /// The round trip, in nanoseconds.
    pub rtt_ns: u64,
    /// This node's monotonic time when the pong arrived.
    pub at: Duration,
}

impl Sample {
    /// The estimate of a pong received at monotonic time `now` (module docs); `None` for a probe
    /// that claims to come from the future.
    #[must_use]
    pub fn estimate(probe: &ClockProbe, now: Duration) -> Option<Self> {
        let rtt_ns = nanos(now).checked_sub(probe.origin_monotonic_ns)?;
        let error_ns = rtt_ns / 2;
        let midpoint = i128::from(probe.origin_wall_ns) + i128::from(error_ns);
        let offset = i128::from(probe.peer_wall_ns) - midpoint;
        Some(Self {
            offset_ns: i64::try_from(offset).unwrap_or(if offset < 0 {
                i64::MIN
            } else {
                i64::MAX
            }),
            error_ns,
            rtt_ns,
            at: now,
        })
    }

    /// The largest offset the sample allows: `|offset| + error`.
    #[must_use]
    pub fn worst_ns(&self) -> u64 {
        self.offset_ns.unsigned_abs().saturating_add(self.error_ns)
    }
}

/// What the monitor concludes at one moment ([`OffsetMonitor::check`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The fresh sample of every peer that has one.
    pub measured: Vec<(u64, Sample)>,
    /// The peers among them beyond `0.8 × max_clock_offset`.
    pub beyond: Vec<u64>,
    /// `0.8 × max_clock_offset`, in nanoseconds.
    pub threshold_ns: u64,
}

impl Verdict {
    /// Whether the peers beyond are a strict majority of the peers measured (module docs).
    #[must_use]
    pub fn out_of_bound(&self) -> bool {
        !self.measured.is_empty() && self.beyond.len() * 2 > self.measured.len()
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} of {} peers measured beyond {} ms:",
            self.beyond.len(),
            self.measured.len(),
            self.threshold_ns / 1_000_000
        )?;
        for (peer, s) in &self.measured {
            #[allow(clippy::cast_precision_loss)] // Milliseconds for a log line.
            let ms = |ns: f64| ns / 1e6;
            #[allow(clippy::cast_precision_loss)]
            let (offset, error) = (ms(s.offset_ns as f64), ms(s.error_ns as f64));
            write!(
                f,
                " node {peer} offset {offset:+.3} ms ± {error:.3} ms{}",
                if self.beyond.contains(peer) {
                    " (beyond)"
                } else {
                    ""
                }
            )?;
        }
        Ok(())
    }
}

/// The samples of a node's peers and the verdict on them (module docs).
#[derive(Debug)]
pub struct OffsetMonitor {
    max_clock_offset: Duration,
    peers: Vec<u64>,
    samples: Mutex<BTreeMap<u64, Sample>>,
    /// Pongs discarded for their round trip (a monitor that discards everything is blind).
    discarded: AtomicU64,
}

impl OffsetMonitor {
    /// A monitor of `peers` under the bound `max_clock_offset` (`cluster.max_clock_offset_ms`).
    #[must_use]
    pub fn new(max_clock_offset: Duration, peers: Vec<u64>) -> Self {
        Self {
            max_clock_offset,
            peers,
            samples: Mutex::default(),
            discarded: AtomicU64::new(0),
        }
    }

    /// Pongs discarded so far because their round trip exceeded [`OffsetMonitor::max_rtt`].
    #[must_use]
    pub fn discarded(&self) -> u64 {
        self.discarded.load(Ordering::Relaxed)
    }

    /// Largest round trip a sample may have: half the bound (module docs).
    #[must_use]
    pub fn max_rtt(&self) -> Duration {
        self.max_clock_offset / 2
    }

    /// `0.8 × max_clock_offset`.
    #[must_use]
    pub fn threshold(&self) -> Duration {
        self.max_clock_offset * 4 / 5
    }

    /// The ping to send now.
    #[must_use]
    pub fn ping(clock: &dyn Clock) -> ClockProbe {
        ClockProbe {
            origin_monotonic_ns: nanos(clock.monotonic()),
            origin_wall_ns: wall_nanos(clock),
            peer_wall_ns: 0,
        }
    }

    /// The pong answering `ping`, read from this node's clock now.
    #[must_use]
    pub fn pong(ping: &ClockProbe, clock: &dyn Clock) -> ClockProbe {
        ClockProbe {
            peer_wall_ns: wall_nanos(clock),
            ..*ping
        }
    }

    /// Records the pong of `peer` received at monotonic time `now`; returns the sample kept, or
    /// `None` for an unknown peer, a probe from the future or a round trip above
    /// [`OffsetMonitor::max_rtt`].
    pub fn record(&self, peer: u64, pong: &ClockProbe, now: Duration) -> Option<Sample> {
        if !self.peers.contains(&peer) {
            return None;
        }
        let sample = Sample::estimate(pong, now)?;
        if sample.rtt_ns > nanos(self.max_rtt()) {
            self.discarded.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        // A pong overtaken by a later one (reordered across reconnects) does not replace it.
        if samples.get(&peer).is_none_or(|old| old.at <= sample.at) {
            samples.insert(peer, sample);
        }
        Some(sample)
    }

    /// The fresh sample of every peer that has one, at monotonic time `now`.
    #[must_use]
    pub fn samples(&self, now: Duration) -> Vec<(u64, Sample)> {
        self.samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, s)| now.saturating_sub(s.at) <= SAMPLE_TTL)
            .map(|(p, s)| (*p, *s))
            .collect()
    }

    /// The verdict at monotonic time `now` (module docs, "Verdict").
    #[must_use]
    pub fn check(&self, now: Duration) -> Verdict {
        let threshold_ns = nanos(self.threshold());
        let measured = self.samples(now);
        let beyond = measured
            .iter()
            .filter(|(_, s)| s.worst_ns() > threshold_ns)
            .map(|(p, _)| *p)
            .collect();
        Verdict {
            measured,
            beyond,
            threshold_ns,
        }
    }
}

/// Fences `store` and logs the verdict critically (module docs, "Action"); returns the report.
pub fn shut_out(store: &RaftStore, verdict: &Verdict) -> String {
    // Fence first: from here on no lease read is served, whatever the shutdown takes.
    store.fence_clock();
    let report = format!("clock offset exceeded: {verdict}");
    error!(
        critical = true,
        beyond = verdict.beyond.len(),
        measured = verdict.measured.len(),
        "{report}; this node stops serving and shuts down (check NTP/chrony on this host)"
    );
    report
}

/// Probes the peers of `transport` every `interval` and judges their clocks (module docs);
/// completes only when the node is out of bound, after fencing `store`, with the report the
/// caller logs as the reason of the shutdown.
pub async fn run_offset_monitor(
    transport: Arc<PeerTransport>,
    store: Arc<RaftStore>,
    clock: Arc<dyn Clock>,
    interval: Duration,
) -> String {
    let monitor = Arc::clone(transport.clock_monitor());
    let (mut discarded, mut blind_rounds) = (monitor.discarded(), 0u64);
    loop {
        transport.send_clock_pings(&*clock);
        clock.sleep(interval).await;
        let verdict = monitor.check(clock.monotonic());
        if verdict.out_of_bound() {
            return shut_out(&store, &verdict);
        }
        // Blind because every pong came back too slowly: say so (about once a minute), it is
        // not the same as peers that are down.
        let now_discarded = monitor.discarded();
        if verdict.measured.is_empty() && now_discarded > discarded {
            if blind_rounds % BLIND_WARNING_ROUNDS == 0 {
                warn!(
                    max_rtt_ms = monitor.max_rtt().as_millis(),
                    "clock offset monitor blind: every peer's round trip exceeds half of \
                     cluster.max_clock_offset_ms; clock offsets are not checked"
                );
            }
            blind_rounds += 1;
        } else {
            blind_rounds = 0;
        }
        discarded = now_discarded;
    }
}

/// Rounds between two warnings of a blind monitor.
const BLIND_WARNING_ROUNDS: u64 = 60;

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;
    /// The bound of consistency.md §6.
    const BOUND: Duration = Duration::from_millis(500);
    const EPOCH_NS: u64 = 1_764_000_000_000 * MS;

    /// A pong for a ping sent at local monotonic `sent_ms` (wall = epoch + same), arriving after
    /// `out_ms` on the way out and `back_ms` on the way back, from a peer whose clock runs
    /// `peer_ahead_ms` ahead. Returns the probe and the local arrival time.
    fn exchange(
        sent_ms: u64,
        out_ms: u64,
        back_ms: u64,
        peer_ahead_ms: i64,
    ) -> (ClockProbe, Duration) {
        let origin_wall_ns = EPOCH_NS + sent_ms * MS;
        let arrive_local = origin_wall_ns + out_ms * MS;
        let peer_wall_ns = arrive_local
            .checked_add_signed(peer_ahead_ms * 1_000_000)
            .unwrap();
        (
            ClockProbe {
                origin_monotonic_ns: sent_ms * MS,
                origin_wall_ns,
                peer_wall_ns,
            },
            Duration::from_millis(sent_ms + out_ms + back_ms),
        )
    }

    /// TC-TXN-009: symmetric delays give the exact offset; asymmetric ones err by at most the
    /// error bound (half the round trip), and the bound covers the truth.
    #[test]
    fn tc_txn_009_offset_estimate_with_symmetric_and_asymmetric_delay() {
        for ahead in [-300i64, 0, 120, 450] {
            let (pong, now) = exchange(1000, 20, 20, ahead);
            let s = Sample::estimate(&pong, now).unwrap();
            assert_eq!(s.offset_ns, ahead * 1_000_000, "symmetric, {ahead} ms");
            assert_eq!((s.rtt_ns, s.error_ns), (40 * MS, 20 * MS));

            // All the delay on the way out: the estimate is off by +rtt/2, within the bound.
            let (pong, now) = exchange(1000, 40, 0, ahead);
            let s = Sample::estimate(&pong, now).unwrap();
            assert_eq!(s.offset_ns, (ahead + 20) * 1_000_000, "asymmetric out");
            assert!(s.offset_ns.abs_diff(ahead * 1_000_000) <= s.error_ns);
            // All on the way back: off by −rtt/2.
            let (pong, now) = exchange(1000, 0, 40, ahead);
            let s = Sample::estimate(&pong, now).unwrap();
            assert_eq!(s.offset_ns, (ahead - 20) * 1_000_000, "asymmetric back");
            assert!(s.offset_ns.abs_diff(ahead * 1_000_000) <= s.error_ns);
            assert_eq!(s.worst_ns(), (ahead - 20).unsigned_abs() * MS + 20 * MS);
        }
        // A probe that claims to be sent after it came back is no sample.
        let (mut pong, now) = exchange(1000, 1, 1, 0);
        pong.origin_monotonic_ns = nanos(now) + 1;
        assert!(Sample::estimate(&pong, now).is_none());
    }

    /// TC-TXN-009: a sample whose round trip exceeds half the bound is ignored; so is an unknown
    /// peer, and a sample stops counting after [`SAMPLE_TTL`].
    #[test]
    fn tc_txn_009_samples_with_large_rtt_or_unknown_peer_are_ignored() {
        let monitor = OffsetMonitor::new(BOUND, vec![2, 3]);
        assert_eq!(monitor.max_rtt(), Duration::from_millis(250));
        // 800 ms ahead but measured across a 300 ms round trip: not trusted.
        let (pong, now) = exchange(1000, 150, 150, 800);
        assert!(monitor.record(2, &pong, now).is_none());
        assert_eq!(monitor.discarded(), 1);
        let (pong, now) = exchange(1000, 125, 125, 800);
        assert!(monitor.record(2, &pong, now).is_some(), "at the limit");
        assert!(monitor.record(4, &pong, now).is_none(), "not a peer");
        assert_eq!(monitor.samples(now).len(), 1);
        assert_eq!(
            monitor.samples(now + SAMPLE_TTL + Duration::from_millis(1)),
            Vec::new()
        );
        let late = monitor.check(now + SAMPLE_TTL * 2);
        assert!(!late.out_of_bound(), "no fresh sample, no verdict");
    }

    /// TC-TXN-009: the verdict. A node beyond 0.8 × the bound from both of its peers is out of
    /// bound; a node with a single bad peer of two is not (minority); the error bound counts
    /// against the node.
    #[test]
    fn tc_txn_009_majority_verdict_with_the_error_bound() {
        let at = |m: &OffsetMonitor, peer, ahead| {
            let (pong, now) = exchange(1000, 10, 10, ahead);
            m.record(peer, &pong, now).unwrap();
            now
        };
        // The skewed node: both peers 450 ms ahead of it.
        let skewed = OffsetMonitor::new(BOUND, vec![2, 3]);
        at(&skewed, 2, 450);
        let now = at(&skewed, 3, 450);
        let verdict = skewed.check(now);
        assert!(verdict.out_of_bound(), "{verdict}");
        assert_eq!(verdict.beyond, vec![2, 3]);
        assert!(
            verdict.to_string().contains("node 2 offset +450.000 ms"),
            "{verdict}"
        );

        // A healthy node seeing one skewed peer and one good one: a minority, stays up.
        let healthy = OffsetMonitor::new(BOUND, vec![1, 3]);
        at(&healthy, 1, -450);
        let now = at(&healthy, 3, 5);
        let verdict = healthy.check(now);
        assert_eq!(verdict.beyond, vec![1]);
        assert!(!verdict.out_of_bound());

        // 395 ms is inside 400 ms, but ± 10 ms of error may put it beyond: counted beyond.
        let edge = OffsetMonitor::new(BOUND, vec![2]);
        let now = at(&edge, 2, 395);
        assert!(edge.check(now).out_of_bound(), "error bound counts");
        let inside = OffsetMonitor::new(BOUND, vec![2]);
        let now = at(&inside, 2, 385);
        assert!(!inside.check(now).out_of_bound());

        // Five nodes: two of four peers beyond is not a strict majority, three is.
        let five = OffsetMonitor::new(BOUND, vec![2, 3, 4, 5]);
        at(&five, 2, 600);
        at(&five, 3, -600);
        at(&five, 4, 0);
        let now = at(&five, 5, 10);
        assert!(!five.check(now).out_of_bound());
        let now = at(&five, 4, 700);
        assert!(five.check(now).out_of_bound());
    }
}
