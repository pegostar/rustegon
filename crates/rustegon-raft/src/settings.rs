// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `[raft]` configuration section (implementation-rules.md §5, coding-standards.md §3.7).
//! Fields are added by the task that introduces each tunable.

use rustegon_common::settings::{FieldSpec, Kind, Mutability, Sensitivity, Settings};
use serde::{Deserialize, Serialize};

/// Default Raft log segment size: 128 MiB (replication.md §2).
pub const DEFAULT_LOG_SEGMENT_SIZE: u64 = 128 << 20;
/// Smallest accepted segment size: 1 MiB. Every segment starts with a snapshot of all groups'
/// metadata, so tiny segments would mostly hold snapshots.
const MIN_LOG_SEGMENT_SIZE: i64 = 1 << 20;
/// Largest accepted segment size: 1 GiB. Recovery rewrites the valid prefix of a torn last
/// segment, and a segment is deleted only as a whole, so larger segments delay reclamation.
const MAX_LOG_SEGMENT_SIZE: i64 = 1 << 30;
/// Default retention budget: a leader keeps 10 000 entries for a lagging follower before
/// leaving it to a snapshot (replication.md §2 "Purge"). At a few hundred bytes per command
/// that is a few MiB per range; a follower further behind costs one snapshot instead.
pub const DEFAULT_LOG_RETENTION_ENTRIES: u64 = 10_000;
/// Largest accepted retention budget: 100 million entries (a log that large is better replaced
/// by a snapshot).
const MAX_LOG_RETENTION_ENTRIES: i64 = 100_000_000;
/// Default snapshot send rate per store: 32 MiB/s (replication.md §6), so that a snapshot does
/// not starve the Raft traffic and client I/O of the store.
pub const DEFAULT_SNAPSHOT_RATE: u64 = 32 << 20;
/// Accepted snapshot rates: 1 MiB/s (a snapshot of a 512 MiB range still takes under 9 min) to
/// 10 GiB/s (above any NIC we target: effectively unlimited).
const MIN_SNAPSHOT_RATE: i64 = 1 << 20;
const MAX_SNAPSHOT_RATE: i64 = 10 << 30;
/// Default Raft tick: 100 ms. Election and heartbeat timeouts are counted in ticks.
pub const DEFAULT_TICK_INTERVAL_MS: u64 = 100;
/// Accepted tick intervals: 10 ms to 10 s.
const MIN_TICK_INTERVAL_MS: i64 = 10;
const MAX_TICK_INTERVAL_MS: i64 = 10_000;
/// Default lease duration: 3 s (ADR-026, replication.md §4 "Failover time", PD-363). The holder
/// extends at half of it; after a leader crash the range serves nothing until what is left of
/// it ran out: at most 3 s + 0.5 s clock margin + a tick, within FR-REP-004's 4.5 s target.
pub const DEFAULT_LEASE_DURATION_MS: u64 = 3_000;
/// Accepted lease durations: 100 ms (a few ticks at the smallest useful tick) to 10 min.
const MIN_LEASE_DURATION_MS: i64 = 100;
const MAX_LEASE_DURATION_MS: i64 = 600_000;
/// Default bound on the bytes of log entries a leader has sent one follower and that follower
/// has not acknowledged: 32 MiB (replication.md §7 "Flow control"; TC-REP-014).
pub const DEFAULT_MAX_INFLIGHT_BYTES: u64 = 32 << 20;
/// Accepted bounds: 1 MiB to 4 GiB. One entry is sent even when it alone is larger, so a small
/// bound slows a follower down without stopping it.
const MIN_MAX_INFLIGHT_BYTES: i64 = 1 << 20;
const MAX_MAX_INFLIGHT_BYTES: i64 = 4 << 30;
/// Default number of raft workers: 0 = `min(available CPUs, 8)` (system-overview.md §3,
/// replication.md §2 "Raft workers"; [`RaftSettings::worker_count`]).
pub const DEFAULT_WORKERS: u64 = 0;
/// Largest accepted worker count: past a few per core the shards only add tick loops.
const MAX_WORKERS: i64 = 256;
/// Cap of the automatic worker count.
const AUTO_WORKERS_CAP: usize = 8;

/// Raft settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RaftSettings {
    /// Size in bytes at which the log store rolls over to a new segment (replication.md §2).
    pub log_segment_size: u64,
    /// Entries a leader keeps for a follower that lags behind before it purges them and sends a
    /// snapshot instead (replication.md §2 "Purge", §6).
    pub log_retention_entries: u64,
    /// Bytes per second a store sends snapshots at, over all its peers (replication.md §6).
    pub snapshot_rate: u64,
    /// Interval of the node's Raft ticker in milliseconds (replication.md §2 "Ticker").
    pub tick_interval_ms: u64,
    /// How long a range lease, or its extension, lasts in milliseconds (replication.md §4).
    pub lease_duration_ms: u64,
    /// Bytes of log entries a leader sends a follower beyond what it acknowledged before it
    /// waits for acknowledgements (replication.md §7 "Flow control").
    pub max_inflight_bytes: u64,
    /// Raft workers a store spreads its ranges over, each with its own lock, ready loop and
    /// log batch (replication.md §2 "Raft workers"); 0 = `min(available CPUs, 8)`.
    pub workers: u64,
}

impl RaftSettings {
    /// The number of raft workers to run: `workers`, or `min(available CPUs, 8)` for 0.
    #[must_use]
    pub fn worker_count(&self) -> usize {
        match usize::try_from(self.workers) {
            Ok(0) => std::thread::available_parallelism()
                .map_or(1, std::num::NonZero::get)
                .min(AUTO_WORKERS_CAP),
            Ok(n) => n,
            Err(_) => AUTO_WORKERS_CAP,
        }
    }
}

impl Default for RaftSettings {
    fn default() -> Self {
        Self {
            log_segment_size: DEFAULT_LOG_SEGMENT_SIZE,
            log_retention_entries: DEFAULT_LOG_RETENTION_ENTRIES,
            snapshot_rate: DEFAULT_SNAPSHOT_RATE,
            tick_interval_ms: DEFAULT_TICK_INTERVAL_MS,
            lease_duration_ms: DEFAULT_LEASE_DURATION_MS,
            max_inflight_bytes: DEFAULT_MAX_INFLIGHT_BYTES,
            workers: DEFAULT_WORKERS,
        }
    }
}

impl Settings for RaftSettings {
    const SECTION: &'static str = "raft";
    const FIELDS: &'static [FieldSpec] = &[
        FieldSpec {
            name: "log_segment_size",
            kind: Kind::Integer {
                min: MIN_LOG_SEGMENT_SIZE,
                max: MAX_LOG_SEGMENT_SIZE,
            },
            // Read when the log store opens; existing segments keep their size.
            mutability: Mutability::Static,
            sensitivity: Sensitivity::Public,
            doc: "Raft log segment size in bytes at which the log store starts a new segment file.",
        },
        FieldSpec {
            name: "log_retention_entries",
            kind: Kind::Integer {
                min: 1,
                max: MAX_LOG_RETENTION_ENTRIES,
            },
            // Read when a range's replica opens.
            mutability: Mutability::Static,
            sensitivity: Sensitivity::Public,
            doc: "Raft log entries a leader keeps for a lagging follower before it sends that follower a snapshot instead.",
        },
        FieldSpec {
            name: "snapshot_rate",
            kind: Kind::Integer {
                min: MIN_SNAPSHOT_RATE,
                max: MAX_SNAPSHOT_RATE,
            },
            // Read when the peer transport starts.
            mutability: Mutability::Static,
            sensitivity: Sensitivity::Public,
            doc: "Bytes per second a store sends Raft snapshots at, shared by all its peers.",
        },
        FieldSpec {
            name: "tick_interval_ms",
            kind: Kind::Integer {
                min: MIN_TICK_INTERVAL_MS,
                max: MAX_TICK_INTERVAL_MS,
            },
            // Read when the ticker starts.
            mutability: Mutability::Static,
            sensitivity: Sensitivity::Public,
            doc: "Interval of the Raft ticker in milliseconds; election and heartbeat timeouts are counted in ticks.",
        },
        FieldSpec {
            name: "lease_duration_ms",
            kind: Kind::Integer {
                min: MIN_LEASE_DURATION_MS,
                max: MAX_LEASE_DURATION_MS,
            },
            // Read when the store opens; a lease in force keeps the expiration it was given.
            mutability: Mutability::Static,
            sensitivity: Sensitivity::Public,
            doc: "Duration of a range lease in milliseconds (cluster mode); the leaseholder extends it at half that time, and after a leader failure the range is unavailable until it expired. At least four times cluster.max_clock_offset_ms.",
        },
        FieldSpec {
            name: "max_inflight_bytes",
            kind: Kind::Integer {
                min: MIN_MAX_INFLIGHT_BYTES,
                max: MAX_MAX_INFLIGHT_BYTES,
            },
            // Read when a range's replica opens.
            mutability: Mutability::Static,
            sensitivity: Sensitivity::Public,
            doc: "Bytes of log entries a leader sends a follower beyond what that follower acknowledged; past it the leader sends it no new entries until it acknowledges (one entry is always sent when nothing else is in flight).",
        },
        FieldSpec {
            name: "workers",
            kind: Kind::Integer {
                min: 0,
                max: MAX_WORKERS,
            },
            // Read when the store opens; nothing about workers is persisted.
            mutability: Mutability::Static,
            sensitivity: Sensitivity::Public,
            doc: "Raft workers a node spreads its ranges over, each with its own lock, ready loop and log batch (cluster mode); 0 = the number of CPUs, at most 8.",
        },
    ];
}

#[cfg(test)]
mod tests {
    use rustegon_common::settings::{Registry, Sources};

    use super::*;

    #[test]
    fn raft_settings_load_with_range_check() {
        let mut registry = Registry::new();
        registry.register::<RaftSettings>().unwrap();
        let config = registry.load(&Sources::default()).unwrap();
        let settings: RaftSettings = config.section().unwrap();
        assert_eq!(settings, RaftSettings::default());
        let load = |flag: &str| {
            registry.load(&Sources {
                flags: vec![flag.to_owned()],
                ..Sources::default()
            })
        };
        assert!(load("raft.log_segment_size=1024").is_err());
        assert!(load("raft.snapshot_rate=1024").is_err());
        assert!(load("raft.tick_interval_ms=1").is_err());
        assert!(load("raft.max_inflight_bytes=1024").is_err());
        assert!(load("raft.workers=257").is_err());
        let workers = load("raft.workers=3").unwrap();
        assert_eq!(workers.section::<RaftSettings>().unwrap().worker_count(), 3);
        let auto = RaftSettings::default().worker_count();
        assert!((1..=8).contains(&auto), "{auto}");
        assert_eq!(
            load("raft.max_inflight_bytes=2097152")
                .unwrap()
                .section::<RaftSettings>()
                .unwrap()
                .max_inflight_bytes,
            2 << 20
        );
        let rate = load("raft.snapshot_rate=2097152").unwrap();
        assert_eq!(
            rate.section::<RaftSettings>().unwrap().snapshot_rate,
            2 << 20
        );
        let ok = load("raft.log_segment_size=2097152").unwrap();
        assert_eq!(
            ok.section::<RaftSettings>().unwrap().log_segment_size,
            2 << 20
        );
    }
}
