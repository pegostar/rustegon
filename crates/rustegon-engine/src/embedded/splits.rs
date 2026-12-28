// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range splits at runtime in cluster mode (distributed-architecture.md §4; FR-SHD-001,
//! AC-SHD-002; M6 wave 3 lane ST, PD-570…PD-574).
//!
//! - **Range ids** (PD-541 (a), PD-571): a split takes its new range's id from the *range id
//!   sequence*, a system key of range 1 incremented by a serializable transaction
//!   ([`EmbeddedDb::allocate_range_id`]), so two leaseholders splitting at once on different
//!   nodes never pick the same id. The sequence starts above every range id this node holds.
//! - **Split points** (`ALTER COLLECTION … SPLIT AT`, PD-573): the statement may run on any
//!   node, while only a range's leaseholder may split it. So the statement records each split
//!   key in the system keyspace (`split_point_key`) and waits until this node's descriptors
//!   show it as a range boundary; the split queue of the node holding the range's lease
//!   performs it. A record outlives a crash of either node: the next leaseholder's queue
//!   performs it. The record then stays: a requested split point is a **sticky boundary**
//!   that the merge queue never merges across (PD-592), whatever asked for it (the statement,
//!   a presplit); [`EmbeddedDb::unsplit_at`] (`ALTER COLLECTION … UNSPLIT AT`) removes it.
//!   A record inside a range (a merge that raced with its statement) splits the range again.
//! - **The split queue** ([`EmbeddedDb::run_split_queue`], one pass per interval on every node,
//!   `rustegond`): for every range this node serves, at most one split per pass and node — the
//!   recorded split points first, then the size and load rules of
//!   `rustegon_cluster::split_queue` — with the split key mapped to a valid split point of its
//!   collection (`EmbeddedDb::split_candidate`, PD-451).
//! - **The merge queue** (the same pass, when it split nothing; PD-574 (a), PD-590, PD-591):
//!   over each pair of adjacent ranges whose boundary is not a split point, at most one step
//!   per pass: the holder of the right range, when it does not hold the left one, moves its
//!   lease to the left range's holder once `split_queue::colocation_due`; the node holding
//!   both merges them once `split_queue::merge_due` (`RaftStore::merge_ranges`). A range frozen
//!   for a merge is always rolled forward, whatever the settings: its holder moves its lease to
//!   the left range's holder, or merges if it holds both. The ranges of a merge in preparation
//!   are kept here (`RaftStore::hold_for_merge`), so lease balancing does not undo the
//!   co-location: from the left range's readiness on, and once both leases are here while
//!   neither range is busy (PD-756: otherwise balancing could move the left range on before
//!   this node's record of it reached `merge_duration`, and the right one chased it).
//!
//! **Persisted formats** (implementation-rules.md §6; fixtures
//! `crates/rustegon-engine/tests/fixtures/formats/split_records/{1,2}/`):
//! - range id sequence `0x02 's' 0x02` → the last id handed out, `u64` big endian (8 bytes);
//! - split point `0x02 'p' ‖ split key` → `version u8`: 2 (sticky: the record stays after the
//!   split, PD-592); 1, written before, is read as 2 (every version-1 record was a requested
//!   split point too; those an older binary deleted after splitting are lost, their boundaries
//!   are not sticky).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use rustegon_catalog::{CatalogRead, Mutation};
use rustegon_cluster::{
    raft_replica::RaftStore,
    range_desc::RangeDescriptor,
    split_queue::{
        self, BlockingWaiter, Observed, QueueOptions, SplitTrigger, Tracker, strictly_inside,
    },
};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    keyenc::{Direction, decode_element},
    keyspace::{
        Family, NS_SYSTEM, NS_USER, ShardHash, family_prefix, is_valid_split, is_valid_split_in,
    },
};

use super::EmbeddedDb;

/// Sub-namespace byte of the split point records.
pub const SUB_SPLIT_POINT: u8 = b'p';
/// Sequence id of the range id sequence (beside the descriptor id sequence `0x01`).
pub const SEQ_RANGE_ID: u8 = 0x02;
/// Format version of a split point record's value (module docs).
pub const SPLIT_POINT_FORMAT_VERSION: u8 = 2;
/// How long `ALTER COLLECTION … SPLIT AT` waits for its splits.
const SPLIT_WAIT: Duration = Duration::from_secs(30);
/// How long the queue waits for one split's proposal.
const QUEUE_WAIT: Duration = Duration::from_secs(10);

/// Key of the range id sequence.
#[must_use]
pub fn range_id_sequence_key() -> Vec<u8> {
    vec![
        NS_SYSTEM,
        rustegon_catalog::keys::SUB_SEQUENCE,
        SEQ_RANGE_ID,
    ]
}

/// Key of the split point record of `split_key`.
#[must_use]
pub fn split_point_key(split_key: &[u8]) -> Vec<u8> {
    let mut k = vec![NS_SYSTEM, SUB_SPLIT_POINT];
    k.extend_from_slice(split_key);
    k
}

/// Checks the value of a split point record (module docs): versions 1 and 2, one byte.
///
/// # Errors
/// `RGN-5002` (corruption) for any other value.
pub fn decode_split_point(value: &[u8]) -> Result<(), Error> {
    match value {
        [1 | 2] => Ok(()),
        _ => Err(Error::new(
            ErrorCode::StorageCorruption,
            format!("split point record {value:02x?}: unknown version"),
        )),
    }
}

/// Splits and merges done by this node (`/metrics`).
#[derive(Debug, Default)]
pub struct SplitStats {
    size: AtomicU64,
    load: AtomicU64,
    manual: AtomicU64,
    merges: AtomicU64,
}

impl SplitStats {
    fn count(&self, trigger: SplitTrigger) {
        let counter = match trigger {
            SplitTrigger::Size => &self.size,
            SplitTrigger::Load => &self.load,
            SplitTrigger::Manual => &self.manual,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Splits by trigger label (`size`, `load`, `manual`).
    #[must_use]
    pub fn splits(&self) -> Vec<(&'static str, u64)> {
        [SplitTrigger::Size, SplitTrigger::Load, SplitTrigger::Manual]
            .into_iter()
            .map(|t| {
                let n = match t {
                    SplitTrigger::Size => &self.size,
                    SplitTrigger::Load => &self.load,
                    SplitTrigger::Manual => &self.manual,
                };
                (t.label(), n.load(Ordering::Relaxed))
            })
            .collect()
    }

    /// Merges.
    #[must_use]
    pub fn merges(&self) -> u64 {
        self.merges.load(Ordering::Relaxed)
    }
}

/// A split the queue performed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitDone {
    /// The range split.
    pub range_id: u64,
    /// The new range.
    pub new_range_id: u64,
    /// Where.
    pub key: Vec<u8>,
    /// Why.
    pub trigger: SplitTrigger,
}

/// A range holding a part of a collection ([`EmbeddedDb::collection_ranges`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionRange {
    /// Range id.
    pub range_id: u64,
    /// First key of the part.
    pub start: Vec<u8>,
    /// Exclusive end of the part.
    pub end: Vec<u8>,
    /// Holder of the lease, as this node knows it; `None` too for a range it has no replica of.
    pub leaseholder: Option<u64>,
}

fn single_node() -> Error {
    Error::new(
        ErrorCode::PreconditionFailed,
        "range splits need cluster mode: a single node holds one range",
    )
    .with_detail("reason", "single_node")
}

impl EmbeddedDb {
    /// The number of ranges this node holds (1 on a single node).
    #[must_use]
    pub fn range_count(&self) -> usize {
        self.raft.as_ref().map_or(1, |s| s.descriptors().len())
    }

    /// The splits and merges this node performed.
    #[must_use]
    pub fn split_stats(&self) -> &SplitStats {
        &self.splits
    }

    /// The ranges holding the documents and index entries of `database.collection`, in key
    /// order (`SHOW RANGES`, FR-SHD-001, PD-805).
    ///
    /// # Errors
    /// `RGN-2009` on a single node, `RGN-1030` (database or collection missing), routing and
    /// transaction errors.
    pub fn collection_ranges(
        &self,
        database: &str,
        collection: &str,
    ) -> Result<Vec<CollectionRange>, Error> {
        let store = self.raft.as_ref().ok_or_else(single_node)?;
        let coll = self.collection(database, collection)?.ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!("collection {collection} not found"),
            )
            .with_detail("kind", "collection")
        })?;
        // Every key family of the collection: the prefix without the family byte.
        let mut start = family_prefix(coll.database_id, coll.id, Family::Document);
        start.pop();
        let end = super::prefix_end(&start)
            .ok_or_else(|| Error::new(ErrorCode::Internal, "collection span without end"))?;
        let parts = self.coord.router().ranges_for_span(&start, &end)?;
        Ok(parts
            .into_iter()
            .map(|part| CollectionRange {
                range_id: part.range.range_id(),
                leaseholder: store.leaseholder(part.range.range_id()),
                start: part.start,
                end: part.end,
            })
            .collect())
    }

    /// A new cluster-unique range id (module docs, PD-571).
    ///
    /// # Errors
    /// `RGN-2009` on a single node; transaction errors; corruption for a malformed sequence.
    pub fn allocate_range_id(&self) -> Result<u64, Error> {
        let store = self.raft.as_ref().ok_or_else(single_node)?;
        let floor = store
            .descriptors()
            .iter()
            .map(|d| d.range_id)
            .max()
            .unwrap_or(super::RANGE_ID);
        let key = range_id_sequence_key();
        self.system_transaction(|h| {
            let last = match h.get(&key)? {
                None => 0,
                Some(v) => u64::from_be_bytes(v.as_slice().try_into().map_err(|_| {
                    Error::new(
                        ErrorCode::StorageCorruption,
                        format!("range id sequence of {} bytes", v.len()),
                    )
                })?),
            };
            let next = last.max(floor) + 1;
            h.apply(vec![Mutation::Put {
                key: key.clone(),
                value: next.to_be_bytes().to_vec(),
            }])?;
            Ok(next)
        })
    }

    /// Splits the cluster's key space at `keys` (`ALTER COLLECTION … SPLIT AT`, module docs):
    /// records them as sticky boundaries and waits until this node's ranges start at each of
    /// them. A key that is a range boundary already only becomes sticky.
    ///
    /// # Errors
    /// `RGN-2009` (`single_node`) outside cluster mode; `RGN-1001` for a key that is not a
    /// valid split point (`rustegon_doc::keyspace::is_valid_split`); `RGN-3002` (retryable,
    /// `reason = split_pending`) when the splits did not apply within 30 s (the records stay:
    /// the queue still performs them); transaction errors.
    pub fn split_at(&self, keys: &[Vec<u8>]) -> Result<(), Error> {
        let store = self.raft.as_ref().ok_or_else(single_node)?;
        for key in keys {
            if !is_valid_split(key) {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("{key:02x?} is not a valid split point"),
                ));
            }
        }
        let boundaries =
            || -> Vec<Vec<u8>> { store.descriptors().into_iter().map(|d| d.start).collect() };
        if keys.is_empty() {
            return Ok(());
        }
        // Every key, a boundary already or not: the record is what keeps it (PD-592).
        self.system_transaction(|h| {
            h.apply(
                keys.iter()
                    .map(|k| Mutation::Put {
                        key: split_point_key(k),
                        value: vec![SPLIT_POINT_FORMAT_VERSION],
                    })
                    .collect(),
            )
        })?;
        let deadline = self.clock.monotonic() + SPLIT_WAIT;
        loop {
            let b = boundaries();
            if keys.iter().all(|k| b.contains(k)) {
                return Ok(());
            }
            if self.clock.monotonic() >= deadline {
                return Err(Error::new(
                    ErrorCode::Unavailable,
                    "the requested splits did not apply in time; they stay requested",
                )
                .with_retryable(true)
                .with_detail("reason", "split_pending"));
            }
            store.wait_progress(Duration::from_millis(50));
        }
    }

    /// Removes the split points `keys` (`ALTER COLLECTION … UNSPLIT AT`, module docs, PD-592):
    /// their boundaries are no longer sticky, and the merge queue may merge across them once
    /// `split_queue::merge_due` holds. A key that was never recorded is ignored (idempotent:
    /// a retried statement succeeds). The boundary itself stays until such a merge.
    ///
    /// # Errors
    /// `RGN-2009` (`single_node`) outside cluster mode; `RGN-1001` for a key that is not a
    /// valid split point; transaction errors.
    pub fn unsplit_at(&self, keys: &[Vec<u8>]) -> Result<(), Error> {
        self.raft.as_ref().ok_or_else(single_node)?;
        // Same check as `split_at`, so both statements accept the same points.
        for key in keys {
            if !is_valid_split(key) {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("{key:02x?} is not a valid split point"),
                ));
            }
        }
        if keys.is_empty() {
            return Ok(());
        }
        self.system_transaction(|h| {
            h.apply(
                keys.iter()
                    .map(|k| Mutation::Delete {
                        key: split_point_key(k),
                    })
                    .collect(),
            )
        })
    }

    /// The recorded split points (module docs).
    fn split_points(&self) -> Result<Vec<Vec<u8>>, Error> {
        let prefix = vec![NS_SYSTEM, SUB_SPLIT_POINT];
        self.system_transaction(|h| {
            h.scan_prefix(&prefix)?
                .into_iter()
                .map(|(k, v)| {
                    decode_split_point(&v)?;
                    Ok(k[prefix.len()..].to_vec())
                })
                .collect()
        })
    }

    /// The valid split point at or below the logical key `key` (PD-451): a document key of the
    /// `D` family is cut at its document (never inside its family), any other key of a
    /// collection at the collection's boundary; `None` outside the user namespace.
    /// `hashing` memoizes each collection's shard hashing (`None`: the collection is gone).
    fn split_candidate(
        &self,
        key: &[u8],
        hashing: &mut BTreeMap<u32, Option<ShardHash>>,
    ) -> Option<Vec<u8>> {
        if key.first() != Some(&NS_USER) || key.len() <= 11 {
            return is_valid_split(key).then(|| key.to_vec());
        }
        let boundary = key[..10].to_vec();
        if key[10] != Family::Document as u8 {
            return Some(boundary);
        }
        let coll_id = u32::from_be_bytes(key[6..10].try_into().ok()?);
        let hash = *hashing.entry(coll_id).or_insert_with(|| {
            self.system_transaction(|h| {
                Ok(match rustegon_catalog::get_descriptor(h, coll_id)? {
                    Some(rustegon_catalog::Descriptor::Collection(c)) => {
                        Some(c.shard_key.shard_hash())
                    }
                    _ => None,
                })
            })
            .ok()
            .flatten()
        });
        let Some(hash) = hash else {
            return Some(boundary);
        };
        let offset = 11 + if hash == ShardHash::Hashed { 2 } else { 0 };
        let document = key
            .get(offset..)
            .and_then(|rest| decode_element(rest, Direction::Ascending).ok())
            .map(|(_, n)| key[..offset + n].to_vec());
        Some(
            document
                .filter(|d| is_valid_split_in(d, hash))
                .unwrap_or(boundary),
        )
    }

    /// One pass of the split and merge queue (module docs): at most one split, on a range this
    /// node serves, or else at most one step of a merge. Returns the split performed, if any.
    ///
    /// # Errors
    /// The errors of the split or merge (the next pass tries again); `RGN-2009` on a single
    /// node.
    pub fn run_split_queue(
        &self,
        tracker: &mut Tracker,
        options: &QueueOptions,
    ) -> Result<Option<SplitDone>, Error> {
        let store = self.raft.as_ref().ok_or_else(single_node)?;
        let now = self.clock.monotonic();
        self.reassert_meta1(store, tracker, now);
        let descriptors = store.descriptors();
        let points = self.split_points()?;
        let served: Vec<u64> = descriptors
            .iter()
            .filter(|d| store.serves(d.range_id))
            .map(|d| d.range_id)
            .collect();
        tracker.retain(&served, &[]);
        let router_ranges = self.coord.router().ranges();
        let mut hashing = BTreeMap::new();
        // Every served range once per pass, splits and merges alike (a second observation at
        // the same instant has no rate).
        let mut seen = BTreeMap::new();
        for d in descriptors.iter().filter(|d| served.contains(&d.range_id)) {
            let local = router_ranges
                .iter()
                .find(|r| r.range_id() == d.range_id)
                .and_then(|r| r.local().cloned());
            let observed = local.as_ref().map_or_else(Default::default, |l| {
                tracker.observe_load(
                    d.range_id,
                    l.load().requests(),
                    l.load().busy(),
                    now,
                    options,
                )
            });
            seen.insert(d.range_id, (observed, local));
        }
        for d in descriptors.iter().filter(|d| served.contains(&d.range_id)) {
            let Some((observed, local)) = seen.get(&d.range_id) else {
                continue;
            };
            let manual = points
                .iter()
                .find(|p| strictly_inside(p, &d.start, &d.end))
                .cloned();
            let (trigger, key) = if let Some(p) = manual {
                (SplitTrigger::Manual, Some(p))
            } else {
                let size = split_queue::approximate_size(store.engine(), &d.start, &d.end);
                match split_queue::split_due(size, observed, options) {
                    None => continue,
                    Some(SplitTrigger::Size) => {
                        let median = split_queue::size_median_key(store.engine(), &d.start, &d.end)
                            .map_err(Error::from)?;
                        let key = median
                            .and_then(|m| self.split_candidate(&m, &mut hashing))
                            .filter(|k| strictly_inside(k, &d.start, &d.end));
                        (SplitTrigger::Size, key)
                    }
                    Some(trigger) => {
                        let samples = local
                            .as_ref()
                            .map(|l| l.load().samples())
                            .unwrap_or_default();
                        let memo = std::cell::RefCell::new(&mut hashing);
                        let key = split_queue::load_split_key(&samples, &d.start, &d.end, &|k| {
                            self.split_candidate(k, &mut memo.borrow_mut())
                        });
                        (trigger, key)
                    }
                }
            };
            let Some(key) = key else {
                tracing::debug!(
                    range_id = d.range_id,
                    ?trigger,
                    "split due, no valid split key"
                );
                continue;
            };
            let new_range_id = self.allocate_range_id()?;
            self.split_and_publish(store, d.range_id, &key, new_range_id)?;
            self.splits.count(trigger);
            if let Some(l) = local {
                l.load().reset_samples();
            }
            tracker.retain(&served, &[d.range_id]);
            tracing::info!(
                range_id = d.range_id,
                new_range_id,
                trigger = trigger.label(),
                "range split"
            );
            return Ok(Some(SplitDone {
                range_id: d.range_id,
                new_range_id,
                key,
                trigger,
            }));
        }
        let seen: BTreeMap<u64, Observed> = seen.into_iter().map(|(id, (o, _))| (id, o)).collect();
        if let Some(MergeStep::Merge { left, .. }) =
            self.run_merge_step(store, &descriptors, &seen, &points, options, tracker)?
        {
            // The left range now carries both loads: a new record.
            tracker.retain(&served, &[left]);
        }
        Ok(None)
    }

    /// The merge half of a pass (module docs; PD-574 (a), PD-590, PD-591): decides over every
    /// pair of adjacent ranges, keeps the ranges of merges in preparation on this node, and
    /// takes at most one step. Returns the step taken.
    ///
    /// Safety (replication.md §2 "Splits and merges", PD-543): a merge is started only with
    /// both leases served here, which `RaftStore::merge_ranges` checks again for the left one
    /// and its proposals for both (only the holder of a range's applied lease proposes). From
    /// the freeze on, the right range's lease moves only to the left range's holder
    /// (`RaftStore::transfer_lease`, PD-591) and lease balancing leaves it alone, so it cannot
    /// leave the merging node except by a failure (expiry, crash); a frozen range is then
    /// rolled forward here by whichever node holds it.
    fn run_merge_step(
        &self,
        store: &RaftStore,
        descriptors: &[RangeDescriptor],
        seen: &BTreeMap<u64, Observed>,
        points: &[Vec<u8>],
        options: &QueueOptions,
        tracker: &mut Tracker,
    ) -> Result<Option<MergeStep>, Error> {
        let now = self.clock.monotonic();
        let mut ranges: Vec<&RangeDescriptor> = descriptors.iter().collect();
        ranges.sort_by(|a, b| a.start.cmp(&b.start));
        let size =
            |d: &RangeDescriptor| split_queue::approximate_size(store.engine(), &d.start, &d.end);
        let small = |bytes: u64| bytes < options.merge_max_bytes;
        let mut held = BTreeSet::new();
        let mut step = None;
        for pair in ranges.windows(2) {
            let (l, r) = (pair[0], pair[1]);
            if l.end != r.start || l.end.is_empty() {
                continue;
            }
            let (left, right) = (l.range_id, r.range_id);
            let (left_here, right_here) = (store.serves(left), store.serves(right));
            // Roll forward (PD-543) into its left neighbour of now (PD-650): whatever the
            // settings and split points.
            if store.frozen_into(right) == Some(left) {
                held.extend([left, right]);
                if step.is_none() {
                    step = if left_here && right_here {
                        Some(MergeStep::Merge { left, right })
                    } else if right_here {
                        store
                            .leaseholder(left)
                            .map(|to| MergeStep::Colocate { right, to })
                    } else {
                        None
                    };
                }
                continue;
            }
            if !options.merge_enabled || points.contains(&r.start) {
                continue;
            }
            let observed = |id| seen.get(&id).copied().unwrap_or_default();
            match (left_here, right_here) {
                (true, _) => {
                    let (left_size, right_size) = (size(l), size(r));
                    let (lo, ro) = (observed(left), observed(right));
                    let not_busy = |o: &Observed| o.qps.is_none() || o.cold_for > Duration::ZERO;
                    let ready = lo.qps.is_some() && lo.cold_for >= options.merge_duration;
                    // The left range is ready: keep both here, the right one when it comes
                    // (not a right range seen busy here: balancing may spread that one). Once
                    // the right range came, keep both while neither is busy even before the
                    // left one is ready (PD-756): this node's record of the left range starts
                    // when its lease arrives, and lease balancing moving it on before
                    // `merge_duration` passed sent the right range chasing it from node to
                    // node, so the merge never started.
                    if small(left_size)
                        && small(right_size)
                        && not_busy(&ro)
                        && (ready || (right_here && not_busy(&lo)))
                    {
                        held.extend([left, right]);
                    }
                    if right_here
                        && step.is_none()
                        && split_queue::merge_due((left_size, &lo), (right_size, &ro), options)
                    {
                        step = Some(MergeStep::Merge { left, right });
                    }
                }
                (false, true) => {
                    // PD-773: not twice within the pause; a left range too busy to merge
                    // moves on with lease balancing, and this range would follow it for ever.
                    if step.is_none()
                        && tracker.may_colocate(right, now, options)
                        && split_queue::colocation_due(
                            size(l),
                            (size(r), &observed(right)),
                            options,
                        )
                        && let Some(to) = store.leaseholder(left)
                    {
                        step = Some(MergeStep::Colocate { right, to });
                    }
                }
                (false, false) => {}
            }
        }
        store.hold_for_merge(held);
        match step {
            Some(MergeStep::Colocate { right, to }) => {
                store.transfer_lease(right, to)?;
                // A frozen range's roll-forward is recorded too and ignores the pause.
                tracker.note_colocated(right, now, options);
                tracing::info!(range_id = right, to, "lease moved for a merge");
            }
            Some(MergeStep::Merge { left, right }) => {
                let waiter = BlockingWaiter {
                    store,
                    clock: self.clock.as_ref(),
                    deadline: self.clock.monotonic() + QUEUE_WAIT,
                };
                let merged = store
                    .merge_ranges(left, right, &waiter)
                    .map_err(Error::from)?;
                self.splits.merges.fetch_add(1, Ordering::Relaxed);
                self.publish_meta1(&[merged]);
                tracing::info!(range_id = left, merged = right, "ranges merged");
            }
            None => {}
        }
        Ok(step)
    }
}

impl EmbeddedDb {
    /// Splits `range_id` at `key` (new range `new_range_id`), then writes both descriptors to
    /// meta1 ([`EmbeddedDb::publish_meta1`]).
    fn split_and_publish(
        &self,
        store: &RaftStore,
        range_id: u64,
        key: &[u8],
        new_range_id: u64,
    ) -> Result<(), Error> {
        let waiter = BlockingWaiter {
            store,
            clock: self.clock.as_ref(),
            deadline: self.clock.monotonic() + QUEUE_WAIT,
        };
        let (left, right) = store
            .split_range(range_id, key, new_range_id, &waiter)
            .map_err(Error::from)?;
        self.publish_meta1(&[left, right]);
        Ok(())
    }

    /// Writes the descriptors of a split or merge this node just performed to meta1 in range 1
    /// (`rustegon_cluster::meta1`, PD-540 (d)). A failure (range 1's lease moving, a crash
    /// right before) is only logged: the split or merge stands, and the re-assertion of the
    /// ranges' leaseholders writes them later (PD-621); until then a lookup in meta1 answers
    /// the old descriptor, whose range refuses the keys it gave away (`RGN-3003`).
    fn publish_meta1(&self, descriptors: &[RangeDescriptor]) {
        let Some(meta) = self.meta1() else {
            return;
        };
        if let Err(e) = meta.write(descriptors) {
            tracing::warn!(error = %e, "meta1 update after a split or merge failed; re-asserted later");
        }
    }

    /// The re-assertion of a queue pass (PD-621), when [`Tracker::meta1_due`]: every range
    /// whose lease this node holds is checked against meta1 on range 1's leaseholder and
    /// written again where it lacks. A failure is logged and retried at the next pass.
    fn reassert_meta1(&self, store: &RaftStore, tracker: &mut Tracker, now: Duration) {
        let version = store.layout_version();
        let served: Vec<u64> = store
            .descriptors()
            .iter()
            .map(|d| d.range_id)
            .filter(|id| store.serves(*id))
            .collect();
        if !tracker.meta1_due(version, &served, now) {
            return;
        }
        let Some(meta) = self.meta1() else {
            return;
        };
        match meta.reassert() {
            Ok(written) => {
                if written > 0 {
                    tracing::info!(written, "meta1 entries re-asserted");
                }
                tracker.meta1_done(version, served, now);
            }
            Err(e) => tracing::debug!(error = %e, "meta1 re-assertion"),
        }
    }
}

/// A step of the merge queue (`EmbeddedDb::run_merge_step`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MergeStep {
    /// The lease of `right` moves to `to`, the holder of its left neighbour.
    Colocate { right: u64, to: u64 },
    /// `right` merges into `left`.
    Merge { left: u64, right: u64 },
}
