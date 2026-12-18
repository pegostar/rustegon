// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The load a range's evaluator serves (distributed-architecture.md §4 "Load split"; FR-SHD-001,
//! PD-572): a request counter, from which the split queue derives QPS, and a uniform sample of
//! the keys of the requests counted, from which it takes the load-weighted median split key.
//!
//! Only requests a client's statement causes count (reads, scans, intent and fast-path
//! writes): commits, resolutions and deadlock probes follow those and would only weigh the
//! anchors. The sample is a reservoir (Algorithm R) of [`LOAD_SAMPLES`] keys: each counted
//! request since the last [`RangeLoad::reset_samples`] has the same chance to be in it, so its
//! median is the median of the load. The draw is a hash of the request's ordinal, not an RNG:
//! the counter already gives every request a distinct number, and a sample needs no
//! unpredictability. The hot path is one atomic increment; the lock is taken only for a
//! request that enters the sample (all of the first [`LOAD_SAMPLES`], then `LOAD_SAMPLES / n`).
//!
//! **Busy time** (the "> 50 % CPU of a core" rule, PD-572, PD-711): the time the range's
//! evaluator spends evaluating requests (every request, not only those counted above: commits
//! and resolutions cost CPU too), minus the time it waits — for the range latch, for a
//! proposal to apply, for the log sync (`waiting`). A wall-time proxy of CPU time: a thread
//! descheduled on a saturated host counts as busy. It is measured only once a meter is
//! installed ([`install_cpu_meter`], `rustegond` at start): two clock readings per request and
//! per wait would advance the simulator's clock, whose readings are budgeted per step, and the
//! accounting is not validated yet (the rule is off by default, PD-711), so the embedded
//! engine, the tests and the simulator measure nothing ([`RangeLoad::busy`] is `None`).

use std::{
    cell::Cell,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use rustegon_sim_api::Clock;

/// The clock busy time is measured with (module docs), once installed.
static CPU_METER: OnceLock<Arc<dyn Clock>> = OnceLock::new();

thread_local! {
    /// Time this thread spent in [`waiting`] (monotonic): an evaluation subtracts what it
    /// waited from its duration by the difference of two readings, so nested waits and waits
    /// outside an evaluation need no bookkeeping.
    static WAITED: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    /// Whether this thread is inside [`waiting`]: a nested wait is part of the outer one.
    static IN_WAIT: Cell<bool> = const { Cell::new(false) };
}

/// Clears [`IN_WAIT`] when the outermost wait ends, unwinding included.
struct WaitScope;

impl Drop for WaitScope {
    fn drop(&mut self) {
        IN_WAIT.with(|w| w.set(false));
    }
}

/// Installs the clock that measures the ranges' busy time (module docs); the first call wins.
/// Returns whether this call installed it.
pub fn install_cpu_meter(clock: Arc<dyn Clock>) -> bool {
    CPU_METER.set(clock).is_ok()
}

/// Runs `f`, a wait of the evaluator (a latch, a proposal, a log sync): its duration is not
/// busy time (module docs).
pub(crate) fn waiting<T>(f: impl FnOnce() -> T) -> T {
    let Some(meter) = CPU_METER.get() else {
        return f();
    };
    if IN_WAIT.with(|w| w.replace(true)) {
        return f();
    }
    let scope = WaitScope;
    let start = meter.monotonic();
    let out = f();
    let waited = meter.monotonic().saturating_sub(start);
    drop(scope);
    WAITED.with(|w| w.set(w.get().saturating_add(waited)));
    out
}

/// Keys kept in a range's load sample.
pub const LOAD_SAMPLES: usize = 64;

/// A range's served load (module docs).
#[derive(Debug, Default)]
pub struct RangeLoad {
    /// Requests counted since the evaluator was created (monotonic).
    requests: AtomicU64,
    /// `requests` when the sample was last reset: the sample covers the requests after it.
    base: AtomicU64,
    samples: Mutex<Vec<Vec<u8>>>,
    /// Busy time in nanoseconds since the evaluator was created (monotonic; module docs).
    busy_nanos: AtomicU64,
}

impl RangeLoad {
    /// Runs `f`, one evaluation, and adds its duration minus its waits to the busy time
    /// (module docs).
    pub(crate) fn evaluating<T>(&self, f: impl FnOnce() -> T) -> T {
        let Some(meter) = CPU_METER.get() else {
            return f();
        };
        let waited_before = WAITED.with(Cell::get);
        let start = meter.monotonic();
        let out = f();
        let elapsed = meter.monotonic().saturating_sub(start);
        let waited = WAITED.with(Cell::get).saturating_sub(waited_before);
        let busy = u64::try_from(elapsed.saturating_sub(waited).as_nanos()).unwrap_or(u64::MAX);
        self.busy_nanos.fetch_add(busy, Ordering::Relaxed);
        out
    }

    /// Busy time since the evaluator was created (monotonic: the CPU share is the difference
    /// of two readings over the time between them); `None` without a meter (module docs).
    #[must_use]
    pub fn busy(&self) -> Option<Duration> {
        CPU_METER
            .get()
            .map(|_| Duration::from_nanos(self.busy_nanos.load(Ordering::Relaxed)))
    }

    /// Counts one request on `key`.
    pub fn record(&self, key: &[u8]) {
        let n = self.requests.fetch_add(1, Ordering::Relaxed) + 1;
        let seen = n.saturating_sub(self.base.load(Ordering::Relaxed));
        let slot = if seen <= LOAD_SAMPLES as u64 {
            None
        } else {
            // Algorithm R: the request replaces slot `j` when `j < LOAD_SAMPLES`, `j` uniform
            // in `[0, seen)`.
            let j = mix(n) % seen;
            match usize::try_from(j) {
                Ok(j) if j < LOAD_SAMPLES => Some(j),
                _ => return,
            }
        };
        let mut samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        match slot {
            Some(j) if j < samples.len() => samples[j] = key.to_vec(),
            _ if samples.len() < LOAD_SAMPLES => samples.push(key.to_vec()),
            _ => {}
        }
    }

    /// Requests counted so far (monotonic: QPS is the difference of two readings).
    #[must_use]
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    /// The keys sampled since the last reset.
    #[must_use]
    pub fn samples(&self) -> Vec<Vec<u8>> {
        self.samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Starts a new sample (after a split, or while the range is not hot: the median must be
    /// that of the recent load).
    pub fn reset_samples(&self) {
        let mut samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        samples.clear();
        self.base.store(self.requests(), Ordering::Relaxed);
    }
}

/// The `SplitMix64` finalizer: spreads consecutive ordinals over the whole `u64` range.
fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pd_572_counts_every_request_and_keeps_a_bounded_uniform_sample() {
        let load = RangeLoad::default();
        for i in 0..10_000u32 {
            load.record(&i.to_be_bytes());
        }
        assert_eq!(load.requests(), 10_000);
        let samples = load.samples();
        assert_eq!(samples.len(), LOAD_SAMPLES);
        // Uniform: roughly half the sampled keys are in the lower half of the key space (64
        // draws: far outside 16..48 would be a broken reservoir, not bad luck).
        let low = samples
            .iter()
            .filter(|k| k.as_slice() < &5_000u32.to_be_bytes()[..]);
        let low = low.count();
        assert!(
            (16..=48).contains(&low),
            "{low} of {LOAD_SAMPLES} below the median"
        );
    }

    /// PD-711: with a meter, an evaluation's busy time is its duration minus the waits inside
    /// it (nested or not), and waits outside an evaluation change nothing. Without one (the
    /// embedded engine, the simulator) nothing is measured — a separate process under
    /// nextest, so the meter this test installs is its own.
    #[test]
    fn pd_711_busy_time_is_evaluation_time_minus_waits() {
        #[derive(Debug, Default)]
        struct Steps(AtomicU64);
        impl Clock for Steps {
            fn monotonic(&self) -> Duration {
                Duration::from_millis(self.0.load(Ordering::SeqCst))
            }
            fn wall(&self) -> std::time::SystemTime {
                std::time::UNIX_EPOCH + self.monotonic()
            }
            fn sleep(&self, _: Duration) -> rustegon_sim_api::BoxFuture<'static, ()> {
                Box::pin(std::future::ready(()))
            }
        }
        let load = RangeLoad::default();
        assert_eq!(load.busy(), None);
        assert_eq!(load.evaluating(|| 7), 7);
        let clock = Arc::new(Steps::default());
        assert!(install_cpu_meter(clock.clone()));
        assert!(!install_cpu_meter(clock.clone()));
        let tick = |ms: u64| clock.0.fetch_add(ms, Ordering::SeqCst);
        assert_eq!(load.busy(), Some(Duration::ZERO));
        load.evaluating(|| {
            tick(3);
            waiting(|| {
                tick(100);
                waiting(|| tick(50));
            });
            tick(2);
        });
        assert_eq!(load.busy(), Some(Duration::from_millis(5)));
        waiting(|| tick(1_000));
        load.evaluating(|| tick(4));
        assert_eq!(load.busy(), Some(Duration::from_millis(9)));
    }

    #[test]
    fn pd_572_reset_starts_a_new_sample_and_keeps_the_count() {
        let load = RangeLoad::default();
        for _ in 0..500 {
            load.record(b"old");
        }
        load.reset_samples();
        for _ in 0..500 {
            load.record(b"new");
        }
        assert_eq!(load.requests(), 1_000);
        assert!(load.samples().iter().all(|k| k == b"new"));
        assert_eq!(load.samples().len(), LOAD_SAMPLES);
    }
}
