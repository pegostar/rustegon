// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Schema changes under faults (ADR-046, ADR-047; PD-747 follow-up 2) on the multi-range
//! harness ([`super::multi_range`], `schema_changes`).
//!
//! **Model.** Two gateways — the run's coordinator over every range and a second one with its
//! own HLC on the same virtual clock — each with its own schema lease cache over one *schema
//! key* in range 1 (a version number). Every data transaction reads the schema key through
//! the cache ([`Txn::leased_get`](rustegon_txn::Txn::leased_get)) before its operations; now
//! and then a *DDL* transaction writes the next version, and its commit drains (ADR-046
//! point 4): the other gateway retires the key and answers, or — the message lost, a seeded
//! share of the drains — the DDL's gateway waits until its HLC passes `commit_ts + lease`
//! (`SimDrain`). The lease is [`SIM_SCHEMA_LEASE`], scaled to the harness's clock (the rules do
//! not depend on its length). The run's network faults, leader moves, restarts and fault
//! points run as in the multi-range workload.
//!
//! **Checked** ([`SchemaSim::check`]): the two-version invariant of ADR-046 "Why it is safe".
//! Each DDL that returned records its *drain point* `P` (its gateway's HLC after the commit
//! returned): no transaction that committed above `P` acted under an older version; and no
//! transaction saw a version that was not written by then (unknown DDL outcomes excepted).

use std::{
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::Duration,
};

use rustegon_mvcc::{Hlc, Timestamp};
use rustegon_sim_api::Clock;
use rustegon_txn::{DrainPeers, schema_lease::SchemaLeaseCache};

use super::{clock::SimClock, cluster::range_key, rng::SimRng};

/// The schema lease of the simulated gateways (module docs).
pub const SIM_SCHEMA_LEASE: Duration = Duration::from_millis(200);

/// Drains delivered to the other gateway, per mille (the others are lost).
const DELIVERED_PER_MILLE: u64 = 700;

/// The schema key: in range 1, past every data key of the run.
#[must_use]
pub fn schema_key() -> Vec<u8> {
    range_key(1, u64::MAX)
}

/// The version stored at the schema key (`None`: version 0).
#[must_use]
pub fn decode_version(bytes: Option<&[u8]>) -> u64 {
    bytes
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map_or(0, u64::from_be_bytes)
}

/// A drain from one gateway to the other over a lossy link (module docs).
struct SimDrain {
    own: Arc<Hlc>,
    clock: Arc<SimClock>,
    peer: OnceLock<(Arc<SchemaLeaseCache>, Arc<Hlc>)>,
    rng: Mutex<SimRng>,
    /// `false`: a lost drain is not waited out (the negative control of the checker).
    wait_lost: bool,
}

impl DrainPeers for SimDrain {
    fn drain_peers(&self, keys: &[Vec<u8>], commit_ts: Timestamp, lease: Duration) {
        let Some((peer, peer_hlc)) = self.peer.get() else {
            return;
        };
        let delivered = self
            .rng
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .chance(DELIVERED_PER_MILLE);
        if delivered {
            // The request carries the sender's clock; the answer the receiver's.
            peer_hlc.update(self.own.now());
            let h = peer.retire(keys, commit_ts);
            self.own.update(h);
            return;
        }
        if !self.wait_lost {
            return;
        }
        // No answer: wait until no transaction of the other gateway can still act under the
        // replaced value (ADR-046 point 4). Virtual time jumps instead of spinning.
        let wall = commit_ts
            .wall
            .saturating_add(u64::try_from(lease.as_nanos()).unwrap_or(u64::MAX));
        loop {
            let now = self.own.now().wall;
            if now > wall {
                return;
            }
            self.clock.advance(Duration::from_nanos(wall - now + 1));
        }
    }
}

/// A DDL that returned: the version it wrote, its commit timestamp and its drain point.
#[derive(Debug, Clone, Copy)]
struct Ddl {
    version: u64,
    commit_ts: Timestamp,
    drained: Timestamp,
}

/// The schema side of a run (module docs).
pub struct SchemaSim {
    /// The caches of gateway 0 (the run's coordinator) and gateway 1.
    pub caches: [Arc<SchemaLeaseCache>; 2],
    /// The HLCs of the two gateways.
    pub hlcs: [Arc<Hlc>; 2],
    /// Which gateway runs a transaction, and whether a step is a DDL.
    pub rng: SimRng,
    ddl: Vec<Ddl>,
    /// Versions written by DDLs of unknown outcome.
    unknown: Vec<u64>,
    /// Committed transactions: commit timestamp, version seen, gateway.
    seen: Vec<(Timestamp, u64, usize)>,
}

impl std::fmt::Debug for SchemaSim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchemaSim")
            .field("ddl", &self.ddl.len())
            .field("seen", &self.seen.len())
            .finish_non_exhaustive()
    }
}

impl SchemaSim {
    /// The two gateways over `hlc` (gateway 0) and a new HLC on `clock`; `wait_lost`: the
    /// drain waits out a lost message (always but in the negative control).
    #[must_use]
    pub fn new(seed: u64, hlc: Arc<Hlc>, clock: &Arc<SimClock>, wait_lost: bool) -> Self {
        let dyn_clock: Arc<dyn Clock> = Arc::clone(clock) as Arc<dyn Clock>;
        let hlcs = [hlc, Arc::new(Hlc::new(Arc::clone(&dyn_clock)))];
        let caches = [0, 1].map(|g: usize| {
            Arc::new(SchemaLeaseCache::new(
                vec![schema_key()],
                SIM_SCHEMA_LEASE,
                Arc::clone(&hlcs[g]),
                Arc::clone(&dyn_clock),
            ))
        });
        let drains = [0usize, 1].map(|g| {
            Arc::new(SimDrain {
                own: Arc::clone(&hlcs[g]),
                clock: Arc::clone(clock),
                peer: OnceLock::new(),
                rng: Mutex::new(SimRng::new(seed ^ 0x6472_6e00 ^ g as u64)),
                wait_lost,
            })
        });
        for (g, drain) in drains.iter().enumerate() {
            let other = 1 - g;
            let _ = drain
                .peer
                .set((Arc::clone(&caches[other]), Arc::clone(&hlcs[other])));
            caches[g].set_peers(Arc::clone(drain) as Arc<dyn DrainPeers>);
        }
        Self {
            caches,
            hlcs,
            rng: SimRng::new(seed ^ 0x7363_6865),
            ddl: Vec::new(),
            unknown: Vec::new(),
            seen: Vec::new(),
        }
    }

    /// Records a DDL of gateway `g` that committed `version` at `commit_ts`: its drain point
    /// is the gateway's HLC now (the commit drained before returning).
    pub fn ddl_committed(&mut self, g: usize, version: u64, commit_ts: Timestamp) {
        let drained = self.hlcs[g].now();
        self.ddl.push(Ddl {
            version,
            commit_ts,
            drained,
        });
    }

    /// Records a DDL whose outcome is unknown.
    pub fn ddl_unknown(&mut self, version: u64) {
        self.unknown.push(version);
    }

    /// Records a transaction of gateway `g` that committed at `commit_ts` having seen
    /// `version`.
    pub fn committed(&mut self, g: usize, version: u64, commit_ts: Timestamp) {
        self.seen.push((commit_ts, version, g));
    }

    /// DDLs that returned, and transactions recorded.
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        (self.ddl.len(), self.seen.len())
    }

    /// The invariants (module docs).
    ///
    /// # Errors
    /// The first violation found.
    pub fn check(&self) -> Result<(), String> {
        for &(t, v, g) in &self.seen {
            if let Some(d) = self.ddl.iter().find(|d| d.drained < t && v < d.version) {
                return Err(format!(
                    "two-version invariant: gateway {g} committed at {t:?} under version {v}, \
                     after the drain point {:?} of version {} (committed at {:?})",
                    d.drained, d.version, d.commit_ts
                ));
            }
            let latest = self
                .ddl
                .iter()
                .filter(|d| d.commit_ts <= t)
                .map(|d| d.version)
                .max()
                .unwrap_or(0);
            if v > latest && !self.unknown.contains(&v) {
                return Err(format!(
                    "gateway {g} committed at {t:?} under version {v}, newer than the latest \
                     written by then ({latest})"
                ));
            }
        }
        Ok(())
    }
}
