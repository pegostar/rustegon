// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! MVCC reads at a timestamp (transaction-management.md §3 visibility rule, §4.2 uncertainty,
//! §10 savepoints).
//!
//! The value of logical key *K* for a reader at `read_ts`:
//! 1. An intent of **another** transaction with `write_ts <= uncertainty_limit` (the limit is
//!    `read_ts` without clock uncertainty) is a conflict: its outcome decides what the reader
//!    must see, so it is reported for resolution ([`MvccError::IntentConflict`]; scans collect
//!    every conflicting intent of the span). Intents above the limit are invisible.
//! 2. An intent of the reader's **own** transaction (same epoch) contributes its newest
//!    provisional value with `seq <= reader seq` not rolled back by a savepoint. Intents of an
//!    older epoch of the same transaction are discarded writes and invisible.
//! 3. Committed versions with `read_ts < ts <= uncertainty_limit` make the read uncertain
//!    ([`MvccError::ReadWithinUncertainty`]).
//! 4. Otherwise the newest version `<= read_ts` decides: a value is returned, a tombstone hides
//!    the key, merge operands accumulate down to the next base (value / tombstone / oldest
//!    version) and are folded with `rustegon_storage::merge::full_merge`.
//!
//! GC: the engine view is pinned (iterator creation) **before** the GC threshold is checked, so
//! a read that passes the check cannot miss a version GC removed (gc.rs, "threshold ordering").

use bytes::Bytes;
use rustegon_storage::{DbIterator, LsmEngine, merge::full_merge, sst::PrefixExtractor};

use crate::{
    error::{MvccError, Result},
    gc::GcThreshold,
    hlc::Timestamp,
    key::{
        LOCAL_PREFIX, MvccKey, MvccPrefixExtractor, TXN_RECORD_MARKER, meta_key, next_logical_key,
        scan_upper_bound, txn_record_anchor, txn_record_key, txn_record_prefix, version_key,
    },
    value::{Intent, IntentValue, SeqRange, TxnId, TxnRecord, VersionValue},
};

/// The reading transaction, for the visibility of its own intents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnContext {
    /// Transaction id.
    pub txn_id: TxnId,
    /// Current epoch.
    pub epoch: u32,
    /// Sequence number of the read: own writes with a higher sequence are not yet visible.
    pub seq: u32,
    /// Sequence ranges rolled back by savepoints.
    pub ignored_seq_ranges: Vec<SeqRange>,
}

/// Parameters of a read.
#[derive(Debug, Clone, Copy)]
pub struct ReadOptions<'a> {
    /// Read timestamp.
    pub read_ts: Timestamp,
    /// Upper end of the uncertainty interval (`>= read_ts`; equal to it when there is no clock
    /// uncertainty, e.g. single node).
    pub uncertainty_limit: Timestamp,
    /// The reading transaction, if any.
    pub txn: Option<&'a TxnContext>,
}

impl ReadOptions<'_> {
    /// A non-transactional read at `read_ts` without uncertainty.
    #[must_use]
    pub fn at(read_ts: Timestamp) -> Self {
        Self {
            read_ts,
            uncertainty_limit: read_ts,
            txn: None,
        }
    }
}

/// What resolving one logical key produced.
enum KeyOutcome {
    Value(Option<Bytes>),
    Conflict(Intent),
}

/// MVCC reader over an engine.
#[derive(Clone, Copy)]
pub struct MvccReader<'a> {
    pub(crate) engine: &'a LsmEngine,
    pub(crate) gc: Option<&'a GcThreshold>,
    /// The replicated GC floor of the range read (ADR-048), checked like `gc`.
    pub(crate) floor: Option<&'a GcThreshold>,
}

impl std::fmt::Debug for MvccReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MvccReader")
            .field("gc", &self.gc)
            .field("floor", &self.floor)
            .finish_non_exhaustive()
    }
}

impl<'a> MvccReader<'a> {
    /// A reader of `engine`; reads below `gc` fail with `RGN-2007`.
    #[must_use]
    pub fn new(engine: &'a LsmEngine, gc: Option<&'a GcThreshold>) -> Self {
        Self {
            engine,
            gc,
            floor: None,
        }
    }

    /// Also refuses reads below `floor`, the range's replicated GC floor (ADR-048 point 1):
    /// checked, like the store's threshold, after the engine view is pinned.
    #[must_use]
    pub fn with_floor(mut self, floor: Option<&'a GcThreshold>) -> Self {
        self.floor = floor;
        self
    }

    /// Refuses `ts` below the store's threshold or the range's floor (`RGN-2007`).
    pub(crate) fn check_gc(&self, ts: Timestamp) -> Result<()> {
        for gc in [self.gc, self.floor].into_iter().flatten() {
            gc.check(ts)?;
        }
        Ok(())
    }

    /// Pins an engine view (`make`), then checks the GC threshold (module docs). A point read
    /// opens [`key_iterator`], a scan [`span_iterator`]: the view then holds only the entries
    /// of that key or span (PD-233, NFR-PERF-001).
    fn open(
        &self,
        opts: &ReadOptions<'_>,
        make: impl FnOnce(&LsmEngine) -> Result<DbIterator>,
    ) -> Result<DbIterator> {
        if opts.uncertainty_limit < opts.read_ts {
            return Err(MvccError::InvalidArgument(
                "uncertainty limit below read timestamp".into(),
            ));
        }
        let iter = make(self.engine)?;
        self.check_gc(opts.read_ts)?;
        Ok(iter)
    }

    /// The value of `key` at `opts.read_ts` (module docs); `None` when absent or deleted.
    ///
    /// # Errors
    /// [`MvccError::IntentConflict`], [`MvccError::ReadWithinUncertainty`],
    /// [`MvccError::BelowGcThreshold`] (`RGN-2007`), corruption and storage errors (including
    /// `RGN-1009` from merging).
    pub fn get(&self, key: &[u8], opts: &ReadOptions<'_>) -> Result<Option<Bytes>> {
        let mut iter = self.open(opts, |e| key_iterator(e, key, &meta_key(key)))?;
        let meta = meta_key(key);
        iter.seek(&meta)?;
        // Every entry of `key` starts with `key ‖ 0x00`, and no other logical key does
        // (data-model.md §3.2).
        if !iter.valid() || !iter.key().starts_with(&meta) {
            return Ok(None);
        }
        match resolve_key(&mut iter, key, opts, false)? {
            KeyOutcome::Value(v) => Ok(v),
            KeyOutcome::Conflict(intent) => Err(MvccError::IntentConflict(vec![intent])),
        }
    }

    /// The visible `(key, value)` pairs of the logical keys in `[start, end)`, ascending, at
    /// most `max_keys` of them (continue at `next_logical_key(last key)`).
    ///
    /// # Errors
    /// As [`MvccReader::get`]; a conflict lists every conflicting intent found in the scanned
    /// part of the span. A key in the span without an MVCC suffix is corruption.
    pub fn scan(
        &self,
        start: &[u8],
        end: &[u8],
        opts: &ReadOptions<'_>,
        max_keys: usize,
    ) -> Result<Vec<(Vec<u8>, Bytes)>> {
        let iter = self.open(opts, |e| span_iterator(e, start, end))?;
        let (out, conflicts) = scan_span(iter, start, end, opts, max_keys, false)?;
        if conflicts.is_empty() {
            Ok(out)
        } else {
            Err(MvccError::IntentConflict(conflicts))
        }
    }

    /// The committed `(key, value)` pairs of the logical keys in `[start, end)` at `read_ts`,
    /// ascending, at most `max_keys` (continue at `next_logical_key(last key)`): every intent is
    /// invisible, whoever holds it.
    ///
    /// Only correct at a **closed** timestamp: one at or below which no transaction can still
    /// commit (`TxnCoordinator::close_timestamp`, PD-063). There every intent at or below
    /// `read_ts` belongs to a transaction that will commit above it or never, so reading past
    /// it is exactly what resolving it would give, without the waits and pushes of a
    /// transactional reader — which is what lets a logical dump read for longer than
    /// `txn.max_duration` (PD-067). The GC threshold is checked as for every read; pin it first.
    ///
    /// # Errors
    /// [`MvccError::BelowGcThreshold`] (`RGN-2007`), corruption and storage errors.
    pub fn scan_committed(
        &self,
        start: &[u8],
        end: &[u8],
        read_ts: Timestamp,
        max_keys: usize,
    ) -> Result<Vec<(Vec<u8>, Bytes)>> {
        let opts = ReadOptions::at(read_ts);
        let iter = self.open(&opts, |e| span_iterator(e, start, end))?;
        Ok(scan_span(iter, start, end, &opts, max_keys, true)?.0)
    }

    /// The committed value of `key` at the closed timestamp `read_ts` (see
    /// [`MvccReader::scan_committed`]).
    ///
    /// # Errors
    /// As [`MvccReader::scan_committed`].
    pub fn get_committed(&self, key: &[u8], read_ts: Timestamp) -> Result<Option<Bytes>> {
        let opts = ReadOptions::at(read_ts);
        let mut iter = self.open(&opts, |e| key_iterator(e, key, &meta_key(key)))?;
        let meta = meta_key(key);
        iter.seek(&meta)?;
        if !iter.valid() || !iter.key().starts_with(&meta) {
            return Ok(None);
        }
        match resolve_key(&mut iter, key, &opts, true)? {
            KeyOutcome::Value(v) => Ok(v),
            KeyOutcome::Conflict(_) => Err(MvccError::corruption(
                "committed-only read reported an intent",
            )),
        }
    }

    /// The intent on `key`, if any (any transaction).
    ///
    /// # Errors
    /// Corruption and storage errors.
    pub fn get_intent(&self, key: &[u8]) -> Result<Option<IntentValue>> {
        self.engine
            .get(&meta_key(key), None)?
            .map(|v| IntentValue::decode(&v))
            .transpose()
    }

    /// The transaction record of `txn_id` anchored at `anchor`, if any.
    ///
    /// # Errors
    /// Corruption and storage errors.
    pub fn get_txn_record(&self, anchor: &[u8], txn_id: &TxnId) -> Result<Option<TxnRecord>> {
        self.engine
            .get(&meta_key(&txn_record_key(anchor, txn_id)), None)?
            .map(|v| TxnRecord::decode(&v))
            .transpose()
    }

    /// The transaction record of `txn_id` and its anchor, found without knowing the anchor:
    /// scans the transaction-record keyspace (`0x01 'k' …`). Records exist only for
    /// transactions with intents that have not finished (a commit or rollback deletes them),
    /// plus aborted ones left by a crash, so the scan is short; it serves the rare status
    /// lookup of a transaction whose coordinator is gone (PD-121).
    ///
    /// # Errors
    /// Corruption and storage errors.
    pub fn find_txn_record(&self, txn_id: &TxnId) -> Result<Option<(Vec<u8>, TxnRecord)>> {
        let prefix = [LOCAL_PREFIX, TXN_RECORD_MARKER];
        let mut iter = self.engine.iterator(None)?;
        iter.seek(&prefix)?;
        while iter.valid() && iter.key().starts_with(&prefix) {
            if let MvccKey::Meta(logical) = MvccKey::decode(iter.key())?
                && let Some(anchor) = txn_record_anchor(logical, txn_id)
            {
                return Ok(Some((anchor, TxnRecord::decode(&iter.value())?)));
            }
            iter.next()?;
        }
        Ok(None)
    }

    /// Every transaction record whose anchor is in `[start, end)` (`end` empty: no upper
    /// bound), with its anchor and transaction id, in key order: the records of one range
    /// (replication.md §2 "Key spans": a record lies in the range holding its anchor). Used by
    /// record garbage collection (transaction-management.md §13.7, PD-641); one pass over the
    /// records keyspace of the span, which holds only unfinished or not yet collected
    /// transactions.
    ///
    /// # Errors
    /// Corruption and storage errors.
    pub fn scan_txn_records(
        &self,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<(Vec<u8>, TxnId, TxnRecord)>> {
        let prefix = [LOCAL_PREFIX, TXN_RECORD_MARKER];
        let upper = (!end.is_empty()).then(|| txn_record_prefix(end));
        let mut out = Vec::new();
        let mut iter = self.engine.iterator(None)?;
        iter.seek(&txn_record_prefix(start))?;
        while iter.valid() && iter.key().starts_with(&prefix) {
            if upper.as_deref().is_some_and(|u| iter.key() >= u) {
                break;
            }
            if let MvccKey::Meta(logical) = MvccKey::decode(iter.key())?
                && let Some(split) = logical.len().checked_sub(16)
                && let Ok(txn_id) = TxnId::try_from(&logical[split..])
                && let Some(anchor) = txn_record_anchor(logical, &txn_id)
            {
                out.push((anchor, txn_id, TxnRecord::decode(&iter.value())?));
            }
            iter.next()?;
        }
        Ok(out)
    }
}

/// Applies the intent on `key` to a read (module docs, rules 1 and 2): `Some` when it decides
/// the outcome (a conflict, or an own value / tombstone); an own merge operand is pushed to
/// `operands` and `None` returned, as for an invisible intent.
fn apply_intent(
    intent: IntentValue,
    key: &[u8],
    opts: &ReadOptions<'_>,
    operands: &mut Vec<Bytes>,
) -> Result<Option<KeyOutcome>> {
    match opts.txn {
        Some(txn) if txn.txn_id == intent.meta.txn_id => {
            if intent.meta.epoch > txn.epoch {
                return Err(MvccError::InvalidArgument(format!(
                    "read at epoch {} sees own intent of later epoch {}",
                    txn.epoch, intent.meta.epoch
                )));
            }
            // An older epoch's intent holds discarded writes: invisible.
            let visible = if intent.meta.epoch == txn.epoch {
                intent.visible(txn.seq, &txn.ignored_seq_ranges)
            } else {
                None
            };
            Ok(match visible {
                Some((_, VersionValue::Value(v))) => Some(KeyOutcome::Value(Some(v.clone()))),
                Some((_, VersionValue::Tombstone)) => Some(KeyOutcome::Value(None)),
                Some((_, VersionValue::MergeOperand(op))) => {
                    operands.push(op.clone());
                    None
                }
                None => None,
            })
        }
        _ if intent.meta.write_ts <= opts.uncertainty_limit => {
            Ok(Some(KeyOutcome::Conflict(Intent {
                key: key.to_vec(),
                meta: intent.meta,
            })))
        }
        // Written above everything the reader may observe.
        _ => Ok(None),
    }
}

/// An iterator over entries of the logical key `key` only: the engine keys in
/// `[lower, key ‖ 0x01)`, where `lower` is an engine key of `key` (key.rs ordering argument).
/// With the MVCC prefix extractor installed (`mvcc_engine_options`) every one of them has the
/// filter prefix `key`, so the files whose filter excludes `key` are left out as well.
pub(crate) fn key_iterator(engine: &LsmEngine, key: &[u8], lower: &[u8]) -> Result<DbIterator> {
    let by_logical_key = engine.prefix_extractor_name() == MvccPrefixExtractor.name();
    Ok(engine.iterator_within(
        lower,
        &next_logical_key(key),
        by_logical_key.then_some(key),
        None,
    )?)
}

/// An iterator over the entries of the logical keys in `[start, end)`: the engine keys in
/// `[start, scan_upper_bound(end))`. `start` is a valid lower bound because every entry of a
/// logical key `K >= start` is `K ‖ 0x00 ‖ …`, which is `>= start` (a scan seeks `start` and
/// never looked below it anyway); the upper bound is above every entry of every logical key
/// below `end` (`scan_upper_bound`), so the scan sees the same entries as an unbounded
/// iterator up to its first key `>= end`, and no longer steps over the (deleted) keys after
/// the span (NFR-PERF-001). The span mixes logical keys, so no filter prefix applies.
pub(crate) fn span_iterator(engine: &LsmEngine, start: &[u8], end: &[u8]) -> Result<DbIterator> {
    Ok(engine.iterator_within(start, &scan_upper_bound(end), None, None)?)
}

/// Visible `(key, value)` pairs of a scan and the conflicting intents it met.
type ScanOutcome = (Vec<(Vec<u8>, Bytes)>, Vec<Intent>);

/// The scan loop of [`MvccReader::scan`] / [`MvccReader::scan_committed`] over `iter`: the
/// visible pairs of `[start, end)` (at most `max_keys`) and the conflicting intents met.
fn scan_span(
    mut iter: DbIterator,
    start: &[u8],
    end: &[u8],
    opts: &ReadOptions<'_>,
    max_keys: usize,
    committed_only: bool,
) -> Result<ScanOutcome> {
    let mut out = Vec::new();
    let mut conflicts = Vec::new();
    iter.seek(start)?;
    while iter.valid() && out.len() < max_keys {
        let key = MvccKey::decode(iter.key())?.logical().to_vec();
        if key.as_slice() >= end {
            break;
        }
        match resolve_key(&mut iter, &key, opts, committed_only)? {
            KeyOutcome::Value(Some(v)) => out.push((key.clone(), v)),
            KeyOutcome::Value(None) => {}
            KeyOutcome::Conflict(intent) => conflicts.push(intent),
        }
        skip_key(&mut iter, &key)?;
    }
    Ok((out, conflicts))
}

/// Entries stepped over with `next` before paying for a seek (PD-233). A seek repositions
/// every source of the iterator (each memtable, L0 file and level) and costs two block
/// lookups per SST source; a step moves one source inside the block it already holds. A key
/// usually has a handful of entries, so stepping reaches the target first.
const STEPS_BEFORE_SEEK: usize = 8;

/// Leaves `iter` on the newest version of `key` at or below `limit`, or past the entries of
/// `key` when it has none. `iter` is on a version of `key` or already past its entries.
fn skip_newer_versions(
    iter: &mut DbIterator,
    key: &[u8],
    meta: &[u8],
    limit: Timestamp,
) -> Result<()> {
    for _ in 0..STEPS_BEFORE_SEEK {
        if !iter.valid() || !iter.key().starts_with(meta) {
            return Ok(());
        }
        match MvccKey::decode(iter.key())? {
            MvccKey::Version(_, ts) if ts > limit => iter.next()?,
            _ => return Ok(()),
        }
    }
    Ok(iter.seek(&version_key(key, limit))?)
}

/// Leaves `iter` past every entry of `key` (key.rs ordering argument). `iter` is on an entry
/// of `key` or already past them.
fn skip_key(iter: &mut DbIterator, key: &[u8]) -> Result<()> {
    let meta = meta_key(key);
    for _ in 0..STEPS_BEFORE_SEEK {
        if !iter.valid() || !iter.key().starts_with(&meta) {
            return Ok(());
        }
        iter.next()?;
    }
    if iter.valid() && iter.key().starts_with(&meta) {
        iter.seek(&next_logical_key(key))?;
    }
    Ok(())
}

/// Resolves `key` (module docs). `iter` is on the first entry of `key`; it is left on an entry
/// of `key` or past them. `committed_only`: skip the intent, whoever holds it
/// ([`MvccReader::scan_committed`]).
fn resolve_key(
    iter: &mut DbIterator,
    key: &[u8],
    opts: &ReadOptions<'_>,
    committed_only: bool,
) -> Result<KeyOutcome> {
    // Merge operands seen so far, newest first.
    let mut operands: Vec<Bytes> = Vec::new();
    let meta = meta_key(key);
    if iter.key() == meta.as_slice() {
        if !committed_only {
            let intent = IntentValue::decode(&iter.value())?;
            if let Some(outcome) = apply_intent(intent, key, opts, &mut operands)? {
                return Ok(outcome);
            }
        }
        // The meta entry sorts before every version of `key`.
        iter.next()?;
    }

    // Versions newer than the uncertainty limit are irrelevant.
    skip_newer_versions(iter, key, &meta, opts.uncertainty_limit)?;
    let mut base: Option<Bytes> = None;
    while iter.valid() && iter.key().starts_with(&meta) {
        let MvccKey::Version(_, ts) = MvccKey::decode(iter.key())? else {
            return Err(MvccError::corruption("second meta entry of a key"));
        };
        if ts > opts.read_ts {
            return Err(MvccError::ReadWithinUncertainty {
                read_ts: opts.read_ts,
                existing: ts,
            });
        }
        match VersionValue::decode(&iter.value())? {
            VersionValue::Value(v) => {
                base = Some(v);
                break;
            }
            VersionValue::Tombstone => break,
            VersionValue::MergeOperand(op) => operands.push(op),
        }
        iter.next()?;
    }
    if operands.is_empty() {
        return Ok(KeyOutcome::Value(base));
    }
    let merged = full_merge(base.as_deref(), operands.iter().map(Bytes::as_ref))?;
    Ok(KeyOutcome::Value(Some(Bytes::from(merged))))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::{path::Path, sync::Arc};

    use proptest::prelude::*;
    use rustegon_sim::SimFileSystem;
    use rustegon_storage::{EngineOptions, WriteBatch};

    use super::*;
    use crate::{gc::mvcc_engine_options, value::TxnMeta, write::MvccWriter};

    fn engine() -> LsmEngine {
        let options =
            mvcc_engine_options(EngineOptions::default(), Arc::new(GcThreshold::default()));
        LsmEngine::open(Arc::new(SimFileSystem::new()), Path::new("/store"), options).unwrap()
    }

    /// Short byte strings over an alphabet with `0x00` (the MVCC separator), `0x01`
    /// (`next_logical_key`), ordinary bytes and `0xFF`: prefixes of each other, ends that are
    /// meta keys or contain the separator, the empty key.
    fn bytes() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(
            prop::sample::select(vec![0x00u8, 0x01, b'a', b'b', 0xFF]),
            0..4,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Every entry of every logical key below `end` sorts below `scan_upper_bound(end)`,
        /// and an end without `0x00` is its own bound.
        #[test]
        fn nfr_perf_001_scan_upper_bound_covers_every_entry_below_the_end(
            key in bytes(),
            end in bytes(),
            wall in any::<u64>(),
            logical in any::<u32>(),
        ) {
            let bound = scan_upper_bound(&end);
            if !end.contains(&0) {
                prop_assert_eq!(&bound, &end);
            }
            if key < end {
                prop_assert!(meta_key(&key) < bound);
                prop_assert!(version_key(&key, Timestamp::new(wall, logical)) < bound);
            }
        }

        /// Differential: a scan over the bounded span iterator returns exactly what the scan
        /// loop returns over an unbounded engine iterator (the behaviour before NFR-PERF-001),
        /// for random keys, versions, intents, spans, limits and readers, transactional and
        /// committed-only.
        #[test]
        fn nfr_perf_001_bounded_scan_matches_unbounded_scan(
            data in prop::collection::btree_map(
                bytes(),
                (
                    prop::collection::btree_map(1u64..6, any::<Option<u8>>(), 0..3),
                    prop::option::of((any::<bool>(), 6u64..10)),
                ),
                0..10,
            ),
            flush_after in 0usize..10,
            spans in prop::collection::vec(
                (bytes(), bytes(), 1usize..6, 0u64..11, any::<bool>()),
                1..8,
            ),
        ) {
            let engine = engine();
            let txn_id = |own: bool| -> TxnId { [u8::from(own) + 1; 16] };
            for (i, (key, (versions, intent))) in data.iter().enumerate() {
                if i == flush_after {
                    engine.flush().unwrap();
                }
                let mut w = MvccWriter::new(&engine, None);
                for (wall, v) in versions {
                    let value = v.map_or(VersionValue::Tombstone, |b| {
                        VersionValue::Value(Bytes::from(vec![b]))
                    });
                    w.put_version(key, Timestamp::new(*wall, 0), &value).unwrap();
                }
                w.commit().unwrap();
                if let Some((own, wall)) = intent {
                    let meta = TxnMeta {
                        txn_id: txn_id(*own),
                        epoch: 0,
                        write_ts: Timestamp::new(*wall, 0),
                        seq: 1,
                        anchor_key: b"anchor".to_vec(),
                        ignored_seq_ranges: Vec::new(),
                    };
                    let mut w = MvccWriter::new(&engine, None);
                    w.put_intent(key, &meta, VersionValue::Value(Bytes::from_static(b"i")))
                        .unwrap();
                    w.commit().unwrap();
                }
            }
            let ctx = TxnContext {
                txn_id: txn_id(true),
                epoch: 0,
                seq: 1,
                ignored_seq_ranges: Vec::new(),
            };
            for (start, end, max_keys, wall, transactional) in spans {
                let ts = Timestamp::new(wall, 0);
                let opts = ReadOptions {
                    read_ts: ts,
                    uncertainty_limit: ts,
                    txn: transactional.then_some(&ctx),
                };
                for committed_only in [false, true] {
                    let bounded = span_iterator(&engine, &start, &end).unwrap();
                    let unbounded = engine.iterator(None).unwrap();
                    let got = scan_span(bounded, &start, &end, &opts, max_keys, committed_only);
                    let want = scan_span(unbounded, &start, &end, &opts, max_keys, committed_only);
                    prop_assert_eq!(format!("{got:?}"), format!("{want:?}"));
                }
            }
        }
    }

    /// The scan of a span ending just before a block of deleted keys does not walk the block
    /// (PROGRESS Known Issue "large writes slow down sharply after a transaction aborted";
    /// storage `nfr_perf_001_bounded_read_does_not_walk_deleted_keys_past_its_bound`): 100 000
    /// deleted intents (an aborted transaction) follow the span. Timed against the same scans
    /// of a span with nothing after it, with a generous margin: unbounded, every scan steps
    /// over all of them.
    #[test]
    fn nfr_perf_001_bounded_scan_does_not_walk_deleted_keys_past_its_end() {
        use rustegon_sim_api::Clock as _;
        let engine = engine();
        let deleted = |i: u32| meta_key(format!("d{i:06}").as_bytes());
        let mut batch = WriteBatch::new();
        for i in 0..100_000 {
            batch.put(&deleted(i), b"intent".to_vec());
        }
        engine.write(&batch).unwrap();
        let mut batch = WriteBatch::new();
        for i in 0..100_000 {
            batch.delete(&deleted(i));
        }
        engine.write(&batch).unwrap();
        let mut w = MvccWriter::new(&engine, None);
        let live = VersionValue::Value(Bytes::from_static(b"live"));
        for key in [b"a", b"y", b"z"] {
            w.put_version(key, Timestamp::new(1, 0), &live).unwrap();
        }
        w.commit().unwrap();

        let reader = MvccReader::new(&engine, None);
        let ts = Timestamp::new(2, 0);
        let clock = rustegon_sim_api::SystemClock::new();
        let scans = |start: &[u8], end: &[u8]| {
            let begin = clock.monotonic();
            for _ in 0..100 {
                let rows = reader
                    .scan(start, end, &ReadOptions::at(ts), usize::MAX)
                    .unwrap();
                assert_eq!(rows.len(), 1);
                let rows = reader.scan_committed(start, end, ts, usize::MAX).unwrap();
                assert_eq!(rows.len(), 1);
            }
            clock.monotonic().saturating_sub(begin)
        };
        let baseline = scans(b"y", b"z");
        let before_deleted = scans(b"a", b"c");
        assert!(
            before_deleted < baseline * 20 + std::time::Duration::from_millis(50),
            "{before_deleted:?} vs {baseline:?}"
        );
    }
}
