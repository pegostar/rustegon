// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Stall diagnostics of a running node (PD-233): the soak saw 40–60 s windows in which every
//! operation was 2–3x slower while the node's CPU did not rise, so the node was waiting. Two
//! cheap probes name what it waits on, as `warn` lines with `took_ms` / `late_ms`:
//!
//! - [`SlowFs`] wraps the node's file system and logs every call slower than [`SLOW_IO`]
//!   (log fsync, SST writes and reads, file removals and renames);
//! - [`stall_probe`] wakes every [`STALL_TICK`] and logs a wake-up late by [`SLOW_IO`] or more:
//!   a blocked or starved async runtime delays every request at once.
//!
//! The logging file system is not wrapped: a slow log write must not log itself.

use std::{
    collections::VecDeque,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use rustegon_sim_api::{Clock, File, FileLock, FileSystem, OpenMode, VolumeSpace};
use tokio::sync::watch;

/// A file-system call or a runtime wake-up this late is logged.
pub const SLOW_IO: Duration = Duration::from_millis(50);
/// Period of [`stall_probe`].
pub const STALL_TICK: Duration = Duration::from_millis(100);

/// Calls summed by [`stall_probe`] every [`SUMMARY_TICKS`]: a slowdown made of many calls
/// below [`SLOW_IO`] (a 2 ms fsync that takes 30 ms) logs no line of its own.
const SUMMED: [&str; 3] = ["sync_data", "append", "read"];
/// Per [`SUMMED`] call: count, total microseconds, longest microseconds since the last summary.
static STATS: [[AtomicU64; 3]; 3] = [const { [const { AtomicU64::new(0) }; 3] }; 3];
/// [`stall_probe`] logs the I/O summary every this many ticks (10 s).
const SUMMARY_TICKS: u32 = 100;

/// Times `f`; logs it when it took [`SLOW_IO`] or longer. Paths are data-directory file names,
/// never document contents.
fn timed<T>(clock: &dyn Clock, op: &'static str, path: &Path, f: impl FnOnce() -> T) -> T {
    let start = clock.monotonic();
    let out = f();
    let took = clock.monotonic().saturating_sub(start);
    if let Some(i) = SUMMED.iter().position(|o| *o == op) {
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        STATS[i][0].fetch_add(1, Ordering::Relaxed);
        STATS[i][1].fetch_add(us, Ordering::Relaxed);
        STATS[i][2].fetch_max(us, Ordering::Relaxed);
    }
    if took >= SLOW_IO {
        tracing::warn!(
            op,
            path = %path.display(),
            took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
            "slow file-system call"
        );
    }
    out
}

/// The syncs of the Raft log since the start, counted against `cluster.slow_disk_ms` (ADR-055).
/// "The 99th percentile is above x" is "more than 1 % took longer than x": two counts say it,
/// so that a sync pays three relaxed additions at most.
#[derive(Default)]
pub struct LogSyncs {
    limit: Duration,
    all: AtomicU64,
    over: AtomicU64,
    over_half: AtomicU64,
}

impl LogSyncs {
    /// `limit` zero turns the rule off.
    pub fn new(limit: Duration) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    fn count(&self, took: Duration) {
        self.all.fetch_add(1, Ordering::Relaxed);
        if took > self.limit / 2 {
            self.over_half.fetch_add(1, Ordering::Relaxed);
            if took > self.limit {
                self.over.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn counts(&self) -> Syncs {
        Syncs {
            all: self.all.load(Ordering::Relaxed),
            over: self.over.load(Ordering::Relaxed),
            over_half: self.over_half.load(Ordering::Relaxed),
        }
    }
}

/// The counts of [`LogSyncs`] at one moment, or over one slot.
#[derive(Clone, Copy, Default)]
struct Syncs {
    all: u64,
    over: u64,
    over_half: u64,
}

/// The minute a disk is judged over: [`SLOTS`] slots of this length.
const SLOT: Duration = Duration::from_secs(10);
const SLOTS: usize = 6;
/// Fewer syncs than this in the minute say nothing.
const MIN_SYNCS: u64 = 20;
/// A slow disk counts as slow at least this long, so that the leases do not flap.
const MIN_SLOW: Duration = Duration::from_secs(300);

/// Whether this node's disk is slow (ADR-055 point 1), judged from [`LogSyncs`]. "Stays above
/// the limit for a minute" means in every slot of it: over the whole minute, one second of slow
/// syncs would already be the slowest hundredth.
pub struct SlowDisk {
    syncs: Arc<LogSyncs>,
    slots: VecDeque<Syncs>,
    /// The counts and the time at the start of the slot under way.
    taken: Option<(Syncs, Duration)>,
    slow_since: Option<Duration>,
}

impl SlowDisk {
    pub fn new(syncs: Arc<LogSyncs>) -> Self {
        Self {
            syncs,
            slots: VecDeque::new(),
            taken: None,
            slow_since: None,
        }
    }

    /// The verdict at `now` (monotonic), logged when it changes; call it about every second.
    pub fn look(&mut self, now: Duration) -> bool {
        if self.syncs.limit.is_zero() {
            return false;
        }
        let counts = self.syncs.counts();
        let (before, since) = *self.taken.get_or_insert((counts, now));
        if now.saturating_sub(since) >= SLOT {
            self.taken = Some((counts, now));
            self.slots.push_back(Syncs {
                all: counts.all - before.all,
                over: counts.over - before.over,
                over_half: counts.over_half - before.over_half,
            });
            if self.slots.len() > SLOTS {
                self.slots.pop_front();
            }
        }
        if self.slots.len() < SLOTS {
            return false;
        }
        let sum = |of: fn(&Syncs) -> u64| self.slots.iter().map(of).sum::<u64>();
        let all = sum(|s| s.all);
        let limit_ms = u64::try_from(self.syncs.limit.as_millis()).unwrap_or(u64::MAX);
        match self.slow_since {
            None if all >= MIN_SYNCS && self.slots.iter().all(|s| s.over * 100 > s.all) => {
                self.slow_since = Some(now);
                let over = sum(|s| s.over);
                tracing::warn!(
                    syncs = all,
                    over,
                    limit_ms,
                    "slow disk: this node hands its leases over (cluster.slow_disk_ms)"
                );
            }
            Some(at) if now.saturating_sub(at) >= MIN_SLOW && sum(|s| s.over_half) * 100 <= all => {
                self.slow_since = None;
                tracing::info!(syncs = all, limit_ms, "the disk is no longer slow");
            }
            _ => {}
        }
        self.slow_since.is_some()
    }
}

/// The node's file system with [`timed`] calls (module docs).
pub struct SlowFs {
    inner: Arc<dyn FileSystem>,
    clock: Arc<dyn Clock>,
    log_syncs: Arc<LogSyncs>,
}

impl SlowFs {
    pub fn new(
        inner: Arc<dyn FileSystem>,
        clock: Arc<dyn Clock>,
        log_syncs: Arc<LogSyncs>,
    ) -> Self {
        Self {
            inner,
            clock,
            log_syncs,
        }
    }

    fn wrap(&self, path: &Path, file: Box<dyn File>) -> Box<dyn File> {
        Box::new(SlowFile {
            inner: file,
            clock: Arc::clone(&self.clock),
            path: path.to_path_buf(),
            // Segments of the Raft log (`rustegon_raft::logstore`).
            log_syncs: path
                .extension()
                .is_some_and(|e| e == "rlog")
                .then(|| Arc::clone(&self.log_syncs)),
        })
    }
}

struct SlowFile {
    inner: Box<dyn File>,
    clock: Arc<dyn Clock>,
    path: PathBuf,
    log_syncs: Option<Arc<LogSyncs>>,
}

/// Test-only fault, absent from release builds (TC-CHAOS-011): while the file named by
/// `RGN_TEST_FAIL_SYNC` exists, syncs of the files with the extension it holds fail.
#[cfg(debug_assertions)]
fn injected_sync_fault(path: &Path) -> io::Result<()> {
    static SWITCH: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    let switch = SWITCH.get_or_init(|| std::env::var_os("RGN_TEST_FAIL_SYNC").map(PathBuf::from));
    let extension = switch
        .as_ref()
        .and_then(|s| std::fs::read_to_string(s).ok());
    if extension.is_some_and(|x| path.extension().is_some_and(|e| e == x.as_str())) {
        return Err(io::Error::other("injected sync failure"));
    }
    Ok(())
}

/// Test-only fault, absent from release builds (TC-CHAOS-009): while the file named by
/// `RGN_TEST_SLOW_SYNC` exists, a sync of the Raft log takes the milliseconds it holds longer.
#[cfg(debug_assertions)]
#[allow(clippy::disallowed_methods)] // A blocking call made slower, not a wait.
fn injected_sync_delay() {
    static SWITCH: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    let switch = SWITCH.get_or_init(|| std::env::var_os("RGN_TEST_SLOW_SYNC").map(PathBuf::from));
    let delay = switch
        .as_ref()
        .and_then(|s| std::fs::read_to_string(s).ok()?.trim().parse().ok());
    if let Some(ms) = delay {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

impl File for SlowFile {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        timed(self.clock.as_ref(), "read", &self.path, || {
            self.inner.read_exact_at(buf, offset)
        })
    }

    fn append(&mut self, buf: &[u8]) -> io::Result<()> {
        let (clock, path) = (Arc::clone(&self.clock), self.path.clone());
        timed(clock.as_ref(), "append", &path, || self.inner.append(buf))
    }

    fn sync_data(&self) -> io::Result<()> {
        #[cfg(debug_assertions)]
        injected_sync_fault(&self.path)?;
        let start = self.clock.monotonic();
        let out = timed(self.clock.as_ref(), "sync_data", &self.path, || {
            #[cfg(debug_assertions)]
            if self.log_syncs.is_some() {
                injected_sync_delay();
            }
            self.inner.sync_data()
        });
        if let Some(syncs) = &self.log_syncs {
            syncs.count(self.clock.monotonic().saturating_sub(start));
        }
        out
    }

    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

impl FileSystem for SlowFs {
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<Box<dyn File>> {
        let file = timed(self.clock.as_ref(), "open", path, || {
            self.inner.open(path, mode)
        })?;
        Ok(self.wrap(path, file))
    }

    fn create_new_private(&self, path: &Path) -> io::Result<Box<dyn File>> {
        let file = self.inner.create_new_private(path)?;
        Ok(self.wrap(path, file))
    }

    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        timed(self.clock.as_ref(), "rename", to, || {
            self.inner.rename(from, to)
        })
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        timed(self.clock.as_ref(), "remove_file", path, || {
            self.inner.remove_file(path)
        })
    }

    fn hard_link(&self, original: &Path, link: &Path) -> io::Result<()> {
        self.inner.hard_link(original, link)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        self.inner.read_dir(path)
    }

    fn volume_space(&self, path: &Path) -> io::Result<Option<VolumeSpace>> {
        self.inner.volume_space(path)
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        timed(self.clock.as_ref(), "sync_dir", path, || {
            self.inner.sync_dir(path)
        })
    }

    fn permission_mode(&self, path: &Path) -> io::Result<Option<u32>> {
        self.inner.permission_mode(path)
    }

    fn try_lock_exclusive(&self, path: &Path) -> io::Result<FileLock> {
        self.inner.try_lock_exclusive(path)
    }

    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_dir(path)
    }
}

/// Logs async-runtime wake-ups late by [`SLOW_IO`] or more until `stopping` turns true
/// (module docs).
pub async fn stall_probe(clock: Arc<dyn Clock>, mut stopping: watch::Receiver<bool>) {
    let mut ticks = 0;
    while !*stopping.borrow() {
        ticks += 1;
        if ticks == SUMMARY_TICKS {
            ticks = 0;
            let take = |i: usize, j: usize| STATS[i][j].swap(0, Ordering::Relaxed);
            tracing::info!(
                sync_n = take(0, 0),
                sync_us = take(0, 1),
                sync_max_us = take(0, 2),
                append_n = take(1, 0),
                append_us = take(1, 1),
                append_max_us = take(1, 2),
                read_n = take(2, 0),
                read_us = take(2, 1),
                read_max_us = take(2, 2),
                "file-system summary"
            );
            #[cfg(feature = "heap-stats")]
            crate::heap_stats::log();
        }
        let start = clock.monotonic();
        tokio::select! {
            () = clock.sleep(STALL_TICK) => {}
            _ = stopping.changed() => return,
        }
        let late = clock
            .monotonic()
            .saturating_sub(start)
            .saturating_sub(STALL_TICK);
        if late >= SLOW_IO {
            tracing::warn!(
                late_ms = u64::try_from(late.as_millis()).unwrap_or(u64::MAX),
                "async runtime stalled"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rustegon_sim_api::{StdFileSystem, SystemClock};

    use super::*;

    /// PD-233: the wrapper is transparent (data written through it reads back unchanged).
    #[test]
    fn pd_233_slow_fs_passes_calls_through() {
        let dir = std::env::temp_dir().join(format!("rgn-slowfs-{}", std::process::id()));
        let fs = SlowFs::new(
            Arc::new(StdFileSystem),
            Arc::new(SystemClock::new()),
            Arc::default(),
        );
        fs.create_dir_all(&dir).unwrap();
        let path = dir.join("f");
        let mut f = fs.open(&path, OpenMode::CreateNew).unwrap();
        f.append(b"abc").unwrap();
        f.sync_data().unwrap();
        assert_eq!(f.size().unwrap(), 3);
        let mut buf = [0; 3];
        fs.open(&path, OpenMode::Read)
            .unwrap()
            .read_exact_at(&mut buf, 0)
            .unwrap();
        assert_eq!(&buf, b"abc");
        drop(f);
        fs.remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    const LIMIT: Duration = Duration::from_millis(100);
    const HEALTHY: Duration = Duration::from_millis(2);
    const DELAYED: Duration = Duration::from_millis(150);

    /// A disk judged every second, as the lease balancer does.
    struct Judged {
        syncs: Arc<LogSyncs>,
        disk: SlowDisk,
        now: u64,
    }

    impl Judged {
        fn new(limit: Duration) -> Self {
            let syncs = Arc::new(LogSyncs::new(limit));
            let disk = SlowDisk::new(Arc::clone(&syncs));
            Self {
                syncs,
                disk,
                now: 1000,
            }
        }

        /// `secs` seconds, each with the syncs `each`; the second of the first change of the
        /// verdict from `before`, if any.
        fn run(&mut self, secs: u64, each: &[Duration], before: bool) -> Option<u64> {
            let mut changed = None;
            for second in 1..=secs {
                for took in each {
                    self.syncs.count(*took);
                }
                self.now += 1;
                let slow = self.disk.look(Duration::from_secs(self.now));
                if slow != before && changed.is_none() {
                    changed = Some(second);
                }
            }
            changed
        }
    }

    /// TC-CHAOS-009, ADR-055 point 1: a log whose syncs stay above the limit makes the node
    /// slow after a minute, not before, and a healthy one never does.
    #[test]
    fn tc_chaos_009_a_log_slow_for_a_minute_makes_the_node_slow() {
        let mut judged = Judged::new(LIMIT);
        assert_eq!(judged.run(300, &[HEALTHY; 50], false), None);
        let after = judged.run(120, &[DELAYED; 3], false).unwrap();
        assert!((55..=75).contains(&after), "slow after {after} s");
    }

    /// ADR-055 point 1: neither a burst of slow syncs (however bad) in a healthy minute, nor
    /// fewer than 20 syncs, nor the limit 0 make a node slow.
    #[test]
    fn tc_chaos_009_a_burst_few_syncs_or_the_rule_off_do_not_make_a_node_slow() {
        let mut judged = Judged::new(LIMIT);
        assert_eq!(judged.run(60, &[HEALTHY; 5], false), None);
        assert_eq!(judged.run(15, &[DELAYED * 10; 5], false), None);
        assert_eq!(judged.run(120, &[HEALTHY; 5], false), None);

        // One sync in each ten seconds, each of them slow: too few to judge.
        let mut idle = Judged::new(LIMIT);
        for _ in 0..30 {
            assert_eq!(idle.run(1, &[DELAYED], false), None);
            assert_eq!(idle.run(9, &[], false), None);
        }

        let mut off = Judged::new(Duration::ZERO);
        assert_eq!(off.run(300, &[DELAYED; 5], false), None);
    }

    /// ADR-055 point 1: well again after a minute at half the limit, and not before 5 minutes;
    /// a disk just below the limit is not well.
    #[test]
    fn tc_chaos_009_a_slow_node_is_well_after_five_minutes_and_a_minute_at_half_the_limit() {
        // Healed at once: the 5 minutes hold it back.
        let mut judged = Judged::new(LIMIT);
        let slow_at = judged.run(90, &[DELAYED; 3], false).unwrap();
        let healed = judged.run(400, &[HEALTHY; 3], true).unwrap();
        let slow_for = 90 - slow_at + healed;
        assert!((300..=311).contains(&slow_for), "slow for {slow_for} s");

        // Healed late: a minute at half the limit is what is missing.
        let mut judged = Judged::new(LIMIT);
        assert!(judged.run(90, &[DELAYED; 3], false).is_some());
        assert_eq!(judged.run(600, &[LIMIT * 3 / 4; 3], true), None);
        let healed = judged.run(120, &[HEALTHY; 3], true).unwrap();
        assert!((55..=75).contains(&healed), "well after {healed} s");
    }
}
