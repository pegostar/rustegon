// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Protected timestamps in range 1 (ADR-048 points 3–7; DEC-045 (7); PD-754 (3)).
//!
//! A cluster-consistent backup reads every range at one timestamp `T` for as long as its export
//! runs. A **protected timestamp record** holds MVCC GC at or below `T` on every node:
//!
//! - **Records** (point 3): key `0x02 'h' ‖ record_id (16 bytes)`, value = protected
//!   timestamp record v1 ([`encode_protection`], fixture
//!   `tests/fixtures/formats/protected_ts/1/record.bin`). They are MVCC data in range 1, written
//!   and deleted by serializable transactions.
//! - **GC pass** (point 4, [`EmbeddedDb::collect_garbage_protected`]): one serializable
//!   read-only transaction reads every record and every subscription record at its read
//!   timestamp `r`; the pass then uses `G = min(r − ttl, ts of every record unexpired at r, the
//!   oldest subscription frontier within the retention)` (the last term is ADR-043's).
//! - **Creation rule** (point 5, [`EmbeddedDb::protect_timestamp`]): a record at `P` commits
//!   at `c` only if `c < P + GC_MIN_TTL`, enforced by a commit deadline on the transaction,
//!   checked before anything is proposed. Why this replaces a cluster-wide lock: take a pass
//!   reading at `r` and a record committed at `c`. If `c <= r` the pass's serializable read saw
//!   it, so `G <= P`. If `c > r`, `G <= r − ttl < c − GC_MIN_TTL < P`, because `ttl >=
//!   GC_MIN_TTL` (`rustegond` refuses a smaller `gc.ttl_secs`). A read on range 1 raises its
//!   timestamp cache, so no record commits at or below `r` after the pass read without the
//!   read seeing it. Either way the pass never collects at or above an unexpired `P`.
//! - **Expiry** (point 6): `expires_at_ms` is set from the lease the owner asks for and moved
//!   by [`EmbeddedDb::extend_protection`]; an expired record protects nothing. A dead owner's
//!   record therefore stops holding history at its expiry; a reader of `T` then fails with
//!   `RGN-2007` once GC passed `T`, it never reads a wrong history (the floors of ADR-048 point
//!   1 refuse it).
//! - **Choosing `T`** (point 7, [`EmbeddedDb::protect_consistent_snapshot`]): the smallest
//!   closed timestamp this node applied over the ranges of the store. Every range is closed at
//!   or above `T`, so no intent sits at or below it (replication.md §5, PD-582) and the state
//!   at `T` is final on every range.

use std::{sync::Arc, time::Duration};

use rustegon_catalog::{CatalogRead, Mutation};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value, rdoc};
use rustegon_mvcc::Timestamp;
use rustegon_txn::{CommitDeadline, Txn, TxnOptions};

use super::{EmbeddedDb, GcOutcome, MAX_ATTEMPTS, TxnReader, apply, cdc::subscription_key};

/// The smallest `gc.ttl` a node accepts (`rustegond`'s `gc.ttl_secs` minimum, 10 min): the
/// creation rule's margin (module docs). Changing it needs the proof above re-checked.
pub const GC_MIN_TTL: Duration = Duration::from_secs(600);

/// The lease a protected timestamp gets unless its owner asks for another (ADR-048 point 6).
pub const DEFAULT_PROTECTION_LEASE: Duration = Duration::from_secs(3600);

/// Format version of a protected timestamp record.
pub const PROTECTION_FORMAT: i64 = 1;
const TYPE_PROTECTION: &str = "protected_timestamp";
const F_FORMAT: &str = "pts_format";
const F_TYPE: &str = "type";
const F_WALL: &str = "ts_wall";
const F_LOGICAL: &str = "ts_logical";
const F_CREATED: &str = "created_at_ms";
const F_EXPIRES: &str = "expires_at_ms";
const F_OWNER_KIND: &str = "owner_kind";
const F_OWNER_ID: &str = "owner_id";
const FIELDS: [&str; 8] = [
    F_FORMAT,
    F_TYPE,
    F_WALL,
    F_LOGICAL,
    F_CREATED,
    F_EXPIRES,
    F_OWNER_KIND,
    F_OWNER_ID,
];

/// The key prefix of the records.
const PREFIX: [u8; 2] = [0x02, b'h'];

/// One protected timestamp (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectionRecord {
    /// The record's id (its key suffix).
    pub id: [u8; 16],
    /// GC never collects at or above it while the record is unexpired.
    pub ts: Timestamp,
    /// Wall clock of the creation, in ms since the Unix epoch.
    pub created_at_ms: i64,
    /// The record protects nothing from this wall-clock time on (ms since the Unix epoch).
    pub expires_at_ms: i64,
    /// What owns it, e.g. `backup_job`.
    pub owner_kind: String,
    /// The owner's id.
    pub owner_id: String,
}

/// The key of record `id`: `0x02 'h' ‖ id`.
#[must_use]
pub fn protection_key(id: &[u8; 16]) -> Vec<u8> {
    let mut key = PREFIX.to_vec();
    key.extend_from_slice(id);
    key
}

fn corrupt(what: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::StorageCorruption,
        format!("protected timestamp record: {what}"),
    )
}

/// Encodes record v1 (`RDoc`; module docs). The id is the key, not part of the value.
///
/// # Errors
/// A wall time that does not fit an `Int64`; `RDoc` encoding errors.
pub fn encode_protection(r: &ProtectionRecord) -> Result<Vec<u8>, Error> {
    let wall = i64::try_from(r.ts.wall).map_err(|_| corrupt("wall time past 2262"))?;
    let mut d = Document::new();
    d.insert(F_FORMAT, Value::Int64(PROTECTION_FORMAT));
    d.insert(F_TYPE, Value::String(TYPE_PROTECTION.into()));
    d.insert(F_WALL, Value::Int64(wall));
    d.insert(F_LOGICAL, Value::Int64(i64::from(r.ts.logical)));
    d.insert(F_CREATED, Value::Int64(r.created_at_ms));
    d.insert(F_EXPIRES, Value::Int64(r.expires_at_ms));
    d.insert(F_OWNER_KIND, Value::String(r.owner_kind.clone()));
    d.insert(F_OWNER_ID, Value::String(r.owner_id.clone()));
    rdoc::encode(&d).map_err(|e| corrupt(e.to_string()))
}

/// Decodes record v1 stored under `key`.
///
/// # Errors
/// `StorageCorruption` for anything but a well-formed v1 record (never panics).
pub fn decode_protection(key: &[u8], bytes: &[u8]) -> Result<ProtectionRecord, Error> {
    let id: [u8; 16] = key
        .strip_prefix(&PREFIX[..])
        .and_then(|rest| rest.try_into().ok())
        .ok_or_else(|| corrupt("bad key"))?;
    let d = rdoc::decode(bytes).map_err(|e| corrupt(e.to_string()))?;
    if let Some((name, _)) = d.iter().find(|(n, _)| !FIELDS.contains(n)) {
        return Err(corrupt(format!("unknown field {name:?}")));
    }
    let int = |n: &str| match d.get(n) {
        Some(Value::Int64(v)) => Ok(*v),
        _ => Err(corrupt(format!("{n} missing or not an integer"))),
    };
    let text = |n: &str| match d.get(n) {
        Some(Value::String(s)) => Ok(s.clone()),
        _ => Err(corrupt(format!("{n} missing or not a string"))),
    };
    if int(F_FORMAT)? != PROTECTION_FORMAT {
        return Err(corrupt("unsupported pts_format"));
    }
    if text(F_TYPE)? != TYPE_PROTECTION {
        return Err(corrupt("type is not \"protected_timestamp\""));
    }
    let wall = u64::try_from(int(F_WALL)?).map_err(|_| corrupt("negative ts_wall"))?;
    let logical = u32::try_from(int(F_LOGICAL)?).map_err(|_| corrupt("bad ts_logical"))?;
    Ok(ProtectionRecord {
        id,
        ts: Timestamp::new(wall, logical),
        created_at_ms: int(F_CREATED)?,
        expires_at_ms: int(F_EXPIRES)?,
        owner_kind: text(F_OWNER_KIND)?,
        owner_id: text(F_OWNER_ID)?,
    })
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// `ts` as ms since the Unix epoch (the wall part of a timestamp is ns since the epoch).
fn wall_ms(ts: Timestamp) -> i64 {
    i64::try_from(ts.wall / 1_000_000).unwrap_or(i64::MAX)
}

impl EmbeddedDb {
    /// Runs `body` over a transaction reader in a serializable transaction and returns its
    /// read timestamp: no local reads, so range 1's reads go to its leaseholder and raise its
    /// timestamp cache (the creation rule's proof needs that).
    fn serializable_read<T>(
        &self,
        mut body: impl FnMut(&TxnReader<'_>) -> Result<T, Error>,
    ) -> Result<(T, Timestamp), Error> {
        self.run(|txn: &mut Txn| {
            let read_ts = txn.read_ts();
            let reader = TxnReader {
                txn: std::cell::RefCell::new(txn),
                failed: std::cell::RefCell::new(None),
                leased: false,
            };
            let result = body(&reader);
            if let Some(e) = reader.failed.into_inner() {
                return Err(e);
            }
            Ok(result.map(|value| (value, read_ts)))
        })
    }

    /// Every protected timestamp record (expired ones included), read serializably.
    ///
    /// # Errors
    /// Transaction errors; a corrupt record.
    pub fn protection_records(&self) -> Result<Vec<ProtectionRecord>, Error> {
        let (rows, _) = self.serializable_read(|r| r.scan_prefix(&PREFIX))?;
        rows.iter().map(|(k, v)| decode_protection(k, v)).collect()
    }

    /// Protects `ts` from MVCC GC for `lease` (ADR-048 points 3, 5, 6): stores a record owned
    /// by `owner_kind`/`owner_id` whose transaction commits only below `ts + GC_MIN_TTL`.
    ///
    /// # Errors
    /// `RGN-2007` (retryable: choose a newer `ts`) when `ts` is below this node's GC threshold
    /// or more than [`GC_MIN_TTL`] in the past, including when the commit could not land below
    /// the deadline; transaction errors.
    pub fn protect_timestamp(
        &self,
        ts: Timestamp,
        owner_kind: &str,
        owner_id: &str,
        lease: Duration,
    ) -> Result<ProtectionRecord, Error> {
        let deadline = Timestamp::new(ts.wall.saturating_add(nanos(GC_MIN_TTL)), ts.logical);
        let too_old = |why: &str| {
            Error::new(
                ErrorCode::ReadTimestampTooOld,
                format!("cannot protect {ts}: {why}; choose a newer timestamp"),
            )
        };
        if ts < self.gc_threshold() {
            return Err(too_old("it is below the GC threshold"));
        }
        let now = self.coord.hlc().now();
        if now >= deadline {
            return Err(too_old("it is older than the smallest gc.ttl"));
        }
        let mut id = [0u8; 16];
        self.rng.fill_bytes(&mut id);
        let record = ProtectionRecord {
            id,
            ts,
            created_at_ms: wall_ms(now),
            expires_at_ms: wall_ms(now).saturating_add(millis(lease)),
            owner_kind: owner_kind.to_owned(),
            owner_id: owner_id.to_owned(),
        };
        let mutation = Mutation::Put {
            key: protection_key(&id),
            value: encode_protection(&record)?,
        };
        let cell = Arc::new(CommitDeadline::new(deadline));
        let result = self.coord.run(&TxnOptions::default(), MAX_ATTEMPTS, |txn| {
            // Point 5: a commit at or above the deadline is refused before it is proposed.
            txn.add_commit_deadline(Arc::clone(&cell));
            apply(txn, std::slice::from_ref(&mutation))
        });
        match result {
            Ok(((), info)) if info.commit_ts < deadline => {
                // Point 5's second safeguard: no range this node holds was collected past `ts`
                // already (the rule is the proof; this catches a broken invariant early).
                if let Some(store) = self.raft_store()
                    && let Some(range) = store
                        .descriptors()
                        .iter()
                        .find(|d| store.gc_floor(d.range_id).get() > ts)
                {
                    let floor = store.gc_floor(range.range_id).get();
                    let _ = self.release_protection(&id);
                    return Err(too_old(&format!(
                        "range {} was collected up to {floor} already",
                        range.range_id
                    )));
                }
                Ok(record)
            }
            // The deadline is checked before the commit; this only guards that check.
            Ok(_) => Err(too_old("the commit landed past the deadline")),
            Err(e) if e.is_retryable() && self.coord.hlc().now() >= deadline => {
                Err(too_old("the commit could not land before the deadline"))
            }
            Err(e) => Err(Error::new(e.code(), e.to_string())),
        }
    }

    /// Moves record `id`'s expiry to `lease` from now (ADR-048 point 6; the owner's
    /// heartbeat). An expired record cannot be revived: GC may have passed its timestamp.
    ///
    /// # Errors
    /// `RGN-1030` when the record is gone; `RGN-2007` when it expired; transaction errors.
    pub fn extend_protection(&self, id: &[u8; 16], lease: Duration) -> Result<(), Error> {
        let key = protection_key(id);
        self.serializable_system_transaction(|t| {
            let bytes = t.get(&key)?.ok_or_else(|| {
                Error::new(ErrorCode::NotFound, "protected timestamp record not found")
            })?;
            let mut record = decode_protection(&key, &bytes)?;
            let now = wall_ms(self.coord.hlc().now());
            if record.expires_at_ms <= now {
                return Err(Error::new(
                    ErrorCode::ReadTimestampTooOld,
                    "the protected timestamp expired; GC may have passed it",
                ));
            }
            record.expires_at_ms = now.saturating_add(millis(lease));
            t.apply(vec![Mutation::Put {
                key: key.clone(),
                value: encode_protection(&record)?,
            }])
        })
    }

    /// Deletes record `id` (its owner is done); `false` if it was already gone.
    ///
    /// # Errors
    /// Transaction errors.
    pub fn release_protection(&self, id: &[u8; 16]) -> Result<bool, Error> {
        let key = protection_key(id);
        self.serializable_system_transaction(|t| {
            let found = t.get(&key)?.is_some();
            if found {
                t.apply(vec![Mutation::Delete { key: key.clone() }])?;
            }
            Ok(found)
        })
    }

    /// The MVCC GC pass held back by protected timestamps and data subscriptions (ADR-048
    /// point 4, ADR-043): reads both kinds of records serializably at `r` and collects up to
    /// `min(r − ttl, unexpired records, frontiers not older than r − subscription_retention)`.
    /// `ttl` must be at least [`GC_MIN_TTL`] for the creation rule to hold (module docs).
    ///
    /// # Errors
    /// Transaction, storage and replica errors; a corrupt record (nothing is collected then).
    pub fn collect_garbage_protected(
        &self,
        ttl: Duration,
        subscription_retention: Duration,
    ) -> Result<GcOutcome, Error> {
        let sub_prefix = subscription_key("");
        let ((records, subscriptions), r) = self.serializable_read(|reader| {
            Ok((
                reader.scan_prefix(&PREFIX)?,
                reader.scan_prefix(&sub_prefix)?,
            ))
        })?;
        let mut target = Timestamp::new(r.wall.saturating_sub(nanos(ttl)), 0);
        let now_ms = wall_ms(r);
        for (k, v) in &records {
            let record = decode_protection(k, v)?;
            if record.expires_at_ms > now_ms {
                target = target.min(record.ts);
            }
        }
        let floor = Timestamp::new(r.wall.saturating_sub(nanos(subscription_retention)), 0);
        for (_, bytes) in &subscriptions {
            for frontier in rustegon_cdc::subscription::decode_record(bytes)?.frontiers {
                let bound = frontier.lower_bound();
                if bound >= floor {
                    target = target.min(bound);
                }
            }
        }
        let used = {
            // ADR-043: a subscription created on this node sees the old threshold or the new.
            let _held = self.cdc_gc_lock();
            self.gc.advance(target)
        };
        let outcome = self.delete_garbage(used)?;
        // Point 6: an expired record protects nothing; its owner died or forgot it. Best
        // effort, the next pass retries.
        let expired: Vec<[u8; 16]> = records
            .iter()
            .filter_map(|(k, v)| decode_protection(k, v).ok())
            .filter(|r| r.expires_at_ms <= now_ms)
            .map(|r| r.id)
            .collect();
        for id in expired {
            if let Err(e) = self.release_protection(&id) {
                tracing::warn!(error = %e, "removing an expired protected timestamp failed");
            }
        }
        Ok(outcome)
    }

    /// The smallest closed timestamp this node applied over the store's ranges (ADR-048 point
    /// 7): every range's state at it is final. On a single node, the HLC's current time.
    ///
    /// # Errors
    /// `Unavailable` (retryable) when a range has no applied closed timestamp here yet.
    pub fn consistent_timestamp(&self) -> Result<Timestamp, Error> {
        let Some(store) = self.raft_store() else {
            return Ok(self.coord.hlc().now());
        };
        let mut t: Option<Timestamp> = None;
        for d in store.descriptors() {
            let Some((closed, _)) = store.closed_timestamp(d.range_id) else {
                return Err(Error::new(
                    ErrorCode::Unavailable,
                    format!(
                        "range {} has no closed timestamp on this node yet; retry",
                        d.range_id
                    ),
                ));
            };
            t = Some(t.map_or(closed, |t| t.min(closed)));
        }
        t.ok_or_else(|| Error::new(ErrorCode::Unavailable, "the store holds no range"))
    }

    /// Chooses `T` ([`Self::consistent_timestamp`]) and protects it
    /// ([`Self::protect_timestamp`]): the start of a cluster-consistent backup (ADR-048 point
    /// 7).
    ///
    /// # Errors
    /// As the two calls.
    pub fn protect_consistent_snapshot(
        &self,
        owner_kind: &str,
        owner_id: &str,
        lease: Duration,
    ) -> Result<ProtectionRecord, Error> {
        let t = self.consistent_timestamp()?;
        self.protect_timestamp(t, owner_kind, owner_id, lease)
    }
}

/// Margin before a snapshot's protection expires within which a cluster dump stops reading:
/// well above the clock-offset bound between nodes (ADR-044, 500 ms).
const EXPIRY_MARGIN_MS: i64 = 5_000;

/// The protected timestamp of a cluster snapshot ([`EmbeddedDb::pin_cluster_snapshot`]),
/// released when the snapshot is dropped (best effort: its expiry is the fallback) unless
/// [`super::PinnedSnapshot::keep_protection`] disarmed it.
#[derive(Debug)]
pub(super) struct SnapshotProtection {
    db: std::sync::Weak<EmbeddedDb>,
    id: [u8; 16],
    /// A lower bound of the record's expiry: raised by each extension made through the
    /// snapshot, so it never claims more protection than the record holds.
    expires_at_ms: std::sync::atomic::AtomicI64,
    armed: std::sync::atomic::AtomicBool,
}

impl SnapshotProtection {
    fn new(db: &Arc<EmbeddedDb>, id: [u8; 16], expires_at_ms: i64) -> Self {
        Self {
            db: Arc::downgrade(db),
            id,
            expires_at_ms: std::sync::atomic::AtomicI64::new(expires_at_ms),
            armed: std::sync::atomic::AtomicBool::new(true),
        }
    }
}

impl Drop for SnapshotProtection {
    fn drop(&mut self) {
        if !self.armed.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        if let Some(db) = self.db.upgrade()
            && let Err(e) = db.release_protection(&self.id)
        {
            tracing::warn!(error = %e, "releasing a cluster snapshot's protection failed");
        }
    }
}

impl super::PinnedSnapshot {
    /// The id of a cluster snapshot's protected timestamp record (`None` on a single node).
    #[must_use]
    pub fn protection_id(&self) -> Option<[u8; 16]> {
        self.protection.as_ref().map(|p| p.id)
    }

    /// Moves the protection's expiry to `lease` from now (the owning job's heartbeat,
    /// ADR-048 point 6). The snapshot then reads until the new expiry, minus the margin.
    ///
    /// # Errors
    /// `RGN-1030` / `RGN-2007` as [`EmbeddedDb::extend_protection`]; `Internal` for a snapshot
    /// without protection or whose store is closed.
    pub fn extend_protection(&self, lease: Duration) -> Result<(), Error> {
        let (Some(p), Some(db)) = (
            self.protection.as_ref(),
            self.protection.as_ref().and_then(|p| p.db.upgrade()),
        ) else {
            return Err(Error::new(
                ErrorCode::Internal,
                "not a cluster snapshot of an open store",
            ));
        };
        // Taken before the extension: the record's new expiry is at least this.
        let floor = wall_ms(db.coord.hlc().now()).saturating_add(millis(lease));
        db.extend_protection(&p.id, lease)?;
        p.expires_at_ms
            .fetch_max(floor, std::sync::atomic::Ordering::AcqRel);
        Ok(())
    }

    /// Leaves the protected timestamp record in place when the snapshot is dropped: a job
    /// that lost its lease must not release the record its adopter now uses.
    pub fn keep_protection(&self) {
        if let Some(p) = &self.protection {
            p.armed.store(false, std::sync::atomic::Ordering::Release);
        }
    }
}

impl EmbeddedDb {
    /// A snapshot of the whole cluster at `T` (ADR-048 point 7; PD-303): `T` is the smallest
    /// closed timestamp applied here; a protected timestamp record keeps every node's GC from
    /// collecting at or above `T` for `lease`, and a local pin keeps this node's compaction
    /// filter off it. Its reads go to each range's leaseholder (`RangeRequest::ExportAt`,
    /// `EmbeddedDb::export_rows`), which answers only once its own applied closed timestamp
    /// reached `T`: any node may take it.
    ///
    /// # Errors
    /// `Unavailable` (retryable) when a range held here has no closed timestamp yet; as
    /// [`Self::protect_timestamp`].
    pub fn pin_cluster_snapshot(
        self: &Arc<Self>,
        owner_kind: &str,
        owner_id: &str,
        lease: Duration,
    ) -> Result<super::PinnedSnapshot, Error> {
        if self.raft_store().is_none() {
            return Err(Error::new(ErrorCode::Internal, "not a cluster store"));
        }
        let record = self.protect_consistent_snapshot(owner_kind, owner_id, lease)?;
        let protection = SnapshotProtection::new(self, record.id, record.expires_at_ms);
        let pin = self.gc.pin(record.ts)?;
        Ok(super::PinnedSnapshot {
            ts: record.ts,
            _pin: pin,
            protection: Some(protection),
        })
    }

    /// The cluster snapshot of an existing protected timestamp record `id` (a job adopted
    /// from a node that died, PD-755, PD-757): the record is extended by `lease` first, so an
    /// expired one (GC may have passed its timestamp) is refused rather than read.
    ///
    /// # Errors
    /// `RGN-1030` when the record is gone; `RGN-2007` when it expired; transaction errors.
    pub fn adopt_cluster_snapshot(
        self: &Arc<Self>,
        id: &[u8; 16],
        lease: Duration,
    ) -> Result<super::PinnedSnapshot, Error> {
        if self.raft_store().is_none() {
            return Err(Error::new(ErrorCode::Internal, "not a cluster store"));
        }
        self.extend_protection(id, lease)?;
        let record = self
            .protection_records()?
            .into_iter()
            .find(|r| r.id == *id)
            .ok_or_else(|| {
                Error::new(ErrorCode::NotFound, "protected timestamp record not found")
            })?;
        let pin = self.gc.pin(record.ts)?;
        Ok(super::PinnedSnapshot {
            ts: record.ts,
            _pin: pin,
            protection: Some(SnapshotProtection::new(
                self,
                record.id,
                record.expires_at_ms,
            )),
        })
    }

    /// A cluster snapshot at `at`, held by the existing record `id` at or below `at` (an XDC
    /// stream's history hold, ADR-049 point 6): the record is extended by `lease` first (an
    /// expired one is refused); dropping the snapshot leaves the record.
    ///
    /// # Errors
    /// `RGN-1030` when the record is gone; `RGN-2007` when it expired; `Internal` when `at` is
    /// below it or on a single node; transaction errors.
    pub fn snapshot_above_hold(
        self: &Arc<Self>,
        id: &[u8; 16],
        at: Timestamp,
        lease: Duration,
    ) -> Result<super::PinnedSnapshot, Error> {
        if self.raft_store().is_none() {
            return Err(Error::new(ErrorCode::Internal, "not a cluster store"));
        }
        self.extend_protection(id, lease)?;
        let record = self
            .protection_records()?
            .into_iter()
            .find(|r| r.id == *id)
            .ok_or_else(|| {
                Error::new(ErrorCode::NotFound, "protected timestamp record not found")
            })?;
        if at < record.ts {
            return Err(Error::new(
                ErrorCode::Internal,
                format!("a snapshot at {at} below its hold at {}", record.ts),
            ));
        }
        let pin = self.gc.pin(record.ts)?;
        let protection = SnapshotProtection::new(self, record.id, record.expires_at_ms);
        protection
            .armed
            .store(false, std::sync::atomic::Ordering::Release);
        Ok(super::PinnedSnapshot {
            ts: at,
            _pin: pin,
            protection: Some(protection),
        })
    }

    /// Whether `snapshot` is a cluster snapshot; if so, that its protection does not expire
    /// within the margin (so GC cannot pass `T` during the next read).
    ///
    /// # Errors
    /// `RGN-2007` when the protection expires within the margin.
    pub(super) fn cluster_snapshot_check(
        &self,
        snapshot: &super::PinnedSnapshot,
    ) -> Result<bool, Error> {
        let Some(protection) = &snapshot.protection else {
            return Ok(false);
        };
        let now = wall_ms(self.coord.hlc().now());
        let expires = protection
            .expires_at_ms
            .load(std::sync::atomic::Ordering::Acquire);
        if now.saturating_add(EXPIRY_MARGIN_MS) >= expires {
            return Err(Error::new(
                ErrorCode::ReadTimestampTooOld,
                "the cluster snapshot's protected timestamp expires; GC may pass it",
            ));
        }
        Ok(true)
    }

    /// Up to `max` rows of `[start, end)` committed at `snapshot`'s `T`, read part by part
    /// from each range's leaseholder (`RangeRequest::ExportAt`). A refusal the router fixes
    /// (lease moved, range split or merged: `RGN-3001`, `RGN-3003`) or a range not closed at
    /// `T` yet (`RGN-3007`) is retried for at most 30 s.
    ///
    /// # Errors
    /// `RGN-2007` when the snapshot's protection expires within the margin; the last error
    /// once the wait is over; any other error at once (`RGN-2007` below a range's GC floor).
    pub fn export_rows(
        &self,
        snapshot: &super::PinnedSnapshot,
        start: &[u8],
        end: &[u8],
        max: usize,
    ) -> Result<Vec<(Vec<u8>, bytes::Bytes)>, Error> {
        use rustegon_txn::eval::{RangeRequest, RangeResponse};

        let deadline = self.clock.monotonic() + EXPORT_WAIT;
        let mut rows = Vec::new();
        let mut from = start.to_vec();
        while rows.len() < max && from.as_slice() < end {
            self.cluster_snapshot_check(snapshot)?;
            let parts = self
                .coord
                .router()
                .ranges_for_span(&from, end)
                .map_err(Error::from)?;
            let Some(part) = parts.into_iter().next() else {
                break;
            };
            let want = max - rows.len();
            let request = RangeRequest::ExportAt {
                start: part.start.clone(),
                end: part.end.clone(),
                ts: snapshot.ts(),
                max_keys: u32::try_from(want).unwrap_or(u32::MAX),
            };
            match part.range.eval(&request, self.coord.config()) {
                Ok(RangeResponse::Rows { rows: got, .. }) => {
                    let full = got.len() >= want;
                    from = match got.last() {
                        Some((key, _)) if full => rustegon_mvcc::key::next_logical_key(key),
                        _ => part.end,
                    };
                    rows.extend(got);
                }
                Ok(other) => {
                    return Err(Error::new(
                        ErrorCode::Internal,
                        format!("an export answered {other:?}"),
                    ));
                }
                Err(e) if e.is_retryable() && self.clock.monotonic() < deadline => {
                    if let Some(store) = self.raft_store() {
                        store.wait_progress(EXPORT_PAUSE);
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(rows)
    }
}

impl EmbeddedDb {
    /// The keys of `[start, end)` changed in `(from, T]`, `T` being `snapshot`'s timestamp,
    /// each with its committed value at `T` or `None` (deleted since `from`), read part by part
    /// from each range's leaseholder (`RangeRequest::ExportChanges`; PD-757, the incremental
    /// export of a cluster backup). Stops after `max` keys and returns where to continue
    /// (`None`: the span is done). A refusal the router fixes (`RGN-3001`, `RGN-3003`) or a
    /// range not closed at `T` yet (`RGN-3007`) is retried for at most 30 s.
    ///
    /// # Errors
    /// `RGN-2007` when the snapshot's protection expires within the margin; the last error
    /// once the wait is over; `RGN-2007` when a range's GC threshold or floor is above
    /// `from` (the deletes since `from` may be gone: take a full backup instead).
    pub fn export_changes(
        &self,
        snapshot: &super::PinnedSnapshot,
        start: &[u8],
        end: &[u8],
        from: rustegon_mvcc::Timestamp,
        max: usize,
    ) -> Result<ExportedChanges, Error> {
        use rustegon_txn::eval::{RangeRequest, RangeResponse};

        if !self.cluster_snapshot_check(snapshot)? {
            return Err(Error::new(
                ErrorCode::Internal,
                "an incremental export needs a cluster snapshot",
            ));
        }
        let deadline = self.clock.monotonic() + EXPORT_WAIT;
        let mut rows = Vec::new();
        let mut next = start.to_vec();
        while rows.len() < max && next.as_slice() < end {
            self.cluster_snapshot_check(snapshot)?;
            let parts = self
                .coord
                .router()
                .ranges_for_span(&next, end)
                .map_err(Error::from)?;
            let Some(part) = parts.into_iter().next() else {
                break;
            };
            let request = RangeRequest::ExportChanges {
                start: part.start.clone(),
                end: part.end.clone(),
                from,
                to: snapshot.ts(),
                max_keys: u32::try_from(max - rows.len()).unwrap_or(u32::MAX),
            };
            match part.range.eval(&request, self.coord.config()) {
                Ok(RangeResponse::ExportRows { rows: got, resume }) => {
                    next = resume.unwrap_or(part.end);
                    rows.extend(got);
                }
                Ok(other) => {
                    return Err(Error::new(
                        ErrorCode::Internal,
                        format!("an incremental export answered {other:?}"),
                    ));
                }
                Err(e) if e.is_retryable() && self.clock.monotonic() < deadline => {
                    if let Some(store) = self.raft_store() {
                        store.wait_progress(EXPORT_PAUSE);
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        let resume = (next.as_slice() < end).then_some(next);
        Ok((rows, resume))
    }
}

/// What [`EmbeddedDb::export_changes`] returns: changed keys with their value at `T` (`None`:
/// deleted), and the key to continue from.
pub type ExportedChanges = (Vec<(Vec<u8>, Option<bytes::Bytes>)>, Option<Vec<u8>>);

/// How long [`EmbeddedDb::export_rows`] retries a part (a closed timestamp lags 3 s by
/// default, a lease move takes a few).
const EXPORT_WAIT: Duration = Duration::from_secs(30);
/// One pause of that wait.
const EXPORT_PAUSE: Duration = Duration::from_millis(50);
