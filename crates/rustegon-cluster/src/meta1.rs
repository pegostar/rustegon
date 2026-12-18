// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Meta1 as cluster data of range 1 (distributed-architecture.md §3 "Range addressing";
//! FR-SHD-001; PD-540 (d), PD-620…PD-624).
//!
//! The meta1 entries (`0x02 'm' ‖ end` → descriptor v2, PD-442) lie in range 1 and are written
//! **only through range 1's log**: a *meta1 update* command, proposed by range 1's leaseholder,
//! carries descriptors; every replica of range 1 turns it into engine writes at apply time with
//! [`resolve`], from its own meta1 entries, which only range 1's log (and range 1's snapshots)
//! changed, so every replica decides alike. Splits and merges no longer write meta1 in their
//! own command (that command is in another range's log, applied by that range's replicas,
//! which need not hold range 1); whoever performed one writes the new descriptors with an
//! update afterwards, and every leaseholder **re-asserts** its ranges periodically
//! ([`stale_entries`]), which repairs an update lost to a crash between the split and its
//! update, or refused while range 1 moved its lease.
//!
//! **Ordering rule** (safety of the routing metadata). For any key, the generation of the
//! range holding it strictly increases over time: a split gives both sides `g + 1`, a merge
//! `max(gL, gR) + 1`, a replica change `g + 1`. So of two descriptors whose spans overlap,
//! the one with the higher generation is the newer, and equal generations of overlapping
//! descriptors are the same descriptor. An update therefore writes a descriptor only if no
//! overlapping entry has a higher generation, and then deletes every overlapping entry (all
//! older or equal): a late update (an older split arriving after a merge, a re-assertion by a
//! leaseholder that lags) can never replace a newer entry, and a merge needs no tombstone —
//! the merged descriptor overlaps both old entries and removes them, while a delayed write of
//! either old side overlaps the merged entry, which is newer, and is dropped. Updates are
//! idempotent (a descriptor equal to its entry writes nothing). What this cannot prevent is a
//! **gap** after a partial repair (one side of a lost split re-asserted before the other): the
//! lookup of a key in it finds an entry that does not hold it and answers `RGN-3003`
//! (retryable), never a wrong range; the other side's re-assertion closes it.
//!
//! **Bootstrap rule** (no recursion). Locating range 1 never reads meta1: range 1 always
//! starts at the empty key and holds every system key (split keys are user keys), so it is
//! found from the node's own replica of range 1 (every node holds one under static placement)
//! and its leaseholder from that replica's applied lease or a `RGN-3001` refusal's leader
//! hint. Range 1's own entry is written like any other, for scans that list every range, but
//! no lookup of range 1 depends on it. A fresh store writes the entries of its initial layout
//! at open (`range_desc::init_descriptors`), the same on every node, through [`resolve`] so
//! that newer entries already in range 1 are never replaced.
//!
//! **Persisted format** (implementation-rules.md §6; fixture
//! `tests/fixtures/formats/meta1_update/1/update.bin`), in range 1's log: the command's first
//! op puts the *meta1 update record* at the meta slot of `0x01 'r' 1 'M'` (a key of range 1,
//! never stored: the apply replaces the command's batch with the result of [`resolve`]),
//! big endian `version u8 (= 1) ‖ count u32 ‖ (len u32 ‖ descriptor v2)*`. The meta1 entries
//! keep their format (descriptor v2).

use std::collections::BTreeMap;

use rustegon_mvcc::{MvccError, ReplicaCommand, ReplicaError, Timestamp, meta_key};
use rustegon_storage::{LsmEngine, WriteBatch};

use crate::{
    range_desc::{FIRST_RANGE_ID, MetaReader, RangeDescriptor, meta1_key},
    range_split::{first_put, id_local},
};

/// Format version of the meta1 update record.
pub const META1_UPDATE_FORMAT_VERSION: u8 = 1;
/// Range-id-local tag of the meta1 update record (in range 1's log only, never stored).
pub const META1_UPDATE_TAG: u8 = b'M';
/// Entries read per meta scan when a whole span is looked at.
const PAGE: usize = 256;

/// The engine key the first op of a meta1 update puts (module docs).
#[must_use]
pub fn update_key() -> Vec<u8> {
    meta_key(&id_local(FIRST_RANGE_ID, META1_UPDATE_TAG))
}

fn corrupt(what: impl Into<String>) -> ReplicaError {
    MvccError::Corruption(what.into()).into()
}

/// Encodes a meta1 update record (module docs).
#[must_use]
pub fn encode_update(descriptors: &[RangeDescriptor]) -> Vec<u8> {
    let mut out = vec![META1_UPDATE_FORMAT_VERSION];
    let count = u32::try_from(descriptors.len()).unwrap_or(u32::MAX);
    out.extend(count.to_be_bytes());
    for d in descriptors.iter().take(count as usize) {
        let bytes = d.encode();
        out.extend(u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend(bytes);
    }
    out
}

/// Decodes a meta1 update record.
///
/// # Errors
/// [`MvccError::Corruption`] for another version, a truncated record, trailing bytes or an
/// undecodable descriptor; never panics.
pub fn decode_update(bytes: &[u8]) -> Result<Vec<RangeDescriptor>, ReplicaError> {
    let bad = || corrupt("malformed meta1 update record");
    let (&version, mut rest) = bytes.split_first().ok_or_else(bad)?;
    if version != META1_UPDATE_FORMAT_VERSION {
        return Err(corrupt(format!("meta1 update record version {version}")));
    }
    let u32_at = |rest: &mut &[u8]| -> Result<usize, ReplicaError> {
        let (head, tail) = rest.split_at_checked(4).ok_or_else(bad)?;
        *rest = tail;
        let n = u32::from_be_bytes(head.try_into().map_err(|_| bad())?);
        usize::try_from(n).map_err(|_| bad())
    };
    let count = u32_at(&mut rest)?;
    // Every descriptor takes at least its length: a count beyond the record is refused
    // before anything is allocated for it.
    if count > rest.len() / 4 {
        return Err(bad());
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u32_at(&mut rest)?;
        let (d, tail) = rest.split_at_checked(len).ok_or_else(bad)?;
        out.push(RangeDescriptor::decode(d)?);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(bad());
    }
    Ok(out)
}

/// The meta1 update command writing `descriptors` (module docs), evaluated at `ts`. Proposed
/// on range 1 only.
#[must_use]
pub fn update_command(descriptors: &[RangeDescriptor], ts: Timestamp) -> ReplicaCommand {
    let mut batch = WriteBatch::new();
    batch.put(&update_key(), encode_update(descriptors));
    ReplicaCommand::new(ts, batch)
}

/// The update `payload` (an encoded command of range `range_id`) carries, if it is a meta1
/// update of range 1: the command and its descriptors, or the decoding error of a record
/// that does not decode (applied as an empty command on every replica alike).
#[must_use]
pub fn in_command(
    range_id: u64,
    payload: &[u8],
) -> Option<(ReplicaCommand, Result<Vec<RangeDescriptor>, ReplicaError>)> {
    if range_id != FIRST_RANGE_ID {
        return None;
    }
    let (command, value) = first_put(payload, &update_key())?;
    Some((command, decode_update(&value)))
}

/// Whether the spans of `a` and `b` share a key.
fn overlaps(a: &RangeDescriptor, b: &RangeDescriptor) -> bool {
    (a.end.is_empty() || b.start < a.end) && (b.end.is_empty() || a.start < b.end)
}

/// The meta1 entries overlapping `d`, in key order.
fn overlapping(
    meta: &dyn MetaReader,
    d: &RangeDescriptor,
) -> Result<Vec<RangeDescriptor>, ReplicaError> {
    let mut out = Vec::new();
    let mut from = d.start.clone();
    loop {
        let page = meta.scan_meta(&from, PAGE)?;
        let full = page.len() == PAGE;
        for o in page {
            if !d.end.is_empty() && o.start >= d.end {
                return Ok(out);
            }
            let last = o.end.is_empty();
            from.clone_from(&o.end);
            out.push(o);
            if last {
                return Ok(out);
            }
        }
        if !full {
            return Ok(out);
        }
    }
}

/// The engine writes of a meta1 update of `update` over the entries in `engine` (module docs,
/// ordering rule): descriptors in order, each written unless an overlapping entry (as left by
/// the ones before it) has a higher generation, replacing every overlapping entry. Applied
/// by every replica of range 1 in the batch of the update's log entry.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable entry.
pub fn resolve(engine: &LsmEngine, update: &[RangeDescriptor]) -> Result<WriteBatch, ReplicaError> {
    // The entries any descriptor of the update may touch, by entry key.
    let mut view: BTreeMap<Vec<u8>, RangeDescriptor> = BTreeMap::new();
    for d in update {
        for o in overlapping(engine, d)? {
            view.entry(meta1_key(&o.end)).or_insert(o);
        }
    }
    let before = view.clone();
    for d in update {
        let over: Vec<(Vec<u8>, u64)> = view
            .iter()
            .filter(|(_, o)| overlaps(o, d))
            .map(|(k, o)| (k.clone(), o.generation))
            .collect();
        // The ordering rule: a newer entry wins, whatever arrives later.
        if over.iter().any(|(_, g)| *g > d.generation) {
            continue;
        }
        for (k, _) in over {
            view.remove(&k);
        }
        view.insert(meta1_key(&d.end), d.clone());
    }
    let mut batch = WriteBatch::new();
    for k in before.keys() {
        if !view.contains_key(k) {
            batch.delete(k);
        }
    }
    for (k, d) in &view {
        if before.get(k) != Some(d) {
            batch.put(k, d.encode());
        }
    }
    Ok(batch)
}

/// Of `served` (the descriptors of ranges this node holds the lease of, as applied here),
/// those meta1 (as `meta` reads it) does not show yet: neither the descriptor itself nor a
/// newer one over its start (this replica lagging behind a change it did not apply). The
/// re-assertion writes them again (module docs).
///
/// # Errors
/// The meta reader's errors.
pub fn stale_entries(
    meta: &dyn MetaReader,
    served: &[RangeDescriptor],
) -> Result<Vec<RangeDescriptor>, ReplicaError> {
    let mut out = Vec::new();
    for d in served {
        let found = meta.scan_meta(&d.start, 1)?.into_iter().next();
        let current = found
            .as_ref()
            .is_some_and(|o| o == d || (o.generation > d.generation && overlaps(o, d)));
        if !current {
            out.push(d.clone());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::cloned_ref_to_slice_refs,
        clippy::assert_is_empty
    )]

    use rustegon_sim_api::StdFileSystem;
    use rustegon_storage::EngineOptions;

    use super::*;

    fn db(id: u8) -> Vec<u8> {
        vec![0x03, 0, 0, 0, 0, id]
    }

    fn desc(id: u64, generation: u64, start: &[u8], end: &[u8]) -> RangeDescriptor {
        let mut d = RangeDescriptor::bounded(id, start.to_vec(), end.to_vec());
        d.generation = generation;
        d
    }

    struct Engine {
        engine: std::sync::Arc<LsmEngine>,
        _dir: tempfile::TempDir,
    }

    fn engine() -> Engine {
        let dir = tempfile::tempdir().unwrap();
        let engine = LsmEngine::open(
            std::sync::Arc::new(StdFileSystem),
            dir.path(),
            EngineOptions::default(),
        )
        .unwrap();
        Engine {
            engine: std::sync::Arc::new(engine),
            _dir: dir,
        }
    }

    fn apply(e: &Engine, update: &[RangeDescriptor]) {
        let batch = resolve(&e.engine, update).unwrap();
        e.engine.write(&batch).unwrap();
    }

    fn entries(e: &Engine) -> Vec<RangeDescriptor> {
        e.engine.scan_meta(&[], 100).unwrap()
    }

    /// The initial layout: [∅, db2) g1 (range 1), [db2, ∅) g1 (range 2).
    fn initial(e: &Engine) -> (RangeDescriptor, RangeDescriptor) {
        let r1 = desc(1, 1, &[], &db(2));
        let r2 = desc(2, 1, &db(2), &[]);
        apply(e, &[r1.clone(), r2.clone()]);
        (r1, r2)
    }

    #[test]
    fn pd_540_meta1_update_record_v1_fixture_and_refusals() {
        let update = vec![desc(2, 3, &db(2), &db(5)), desc(9, 3, &db(5), &[])];
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/meta1_update/1/update.bin");
        assert_eq!(encode_update(&update), fixture, "v1 written as fixed");
        assert_eq!(decode_update(fixture).unwrap(), update);
        for cut in 0..fixture.len() {
            assert!(decode_update(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(decode_update(&[fixture, &[0][..]].concat()).is_err());
        for version in [0, 2, 0xFF] {
            let mut other = fixture.to_vec();
            other[0] = version;
            assert!(decode_update(&other).is_err(), "version {version}");
        }
        let mut huge = vec![META1_UPDATE_FORMAT_VERSION];
        huge.extend(u32::MAX.to_be_bytes());
        assert!(decode_update(&huge).is_err());
        // The command is recognised on range 1 only, by its first op.
        let payload = update_command(&update, Timestamp::new(7, 0))
            .encode()
            .unwrap();
        let (cmd, found) = in_command(FIRST_RANGE_ID, &payload).unwrap();
        assert_eq!(found.unwrap(), update);
        assert_eq!(cmd.ts, Timestamp::new(7, 0));
        assert!(in_command(2, &payload).is_none());
        let mut other = WriteBatch::new();
        other.put(&meta1_key(&db(2)), vec![1]);
        let plain = ReplicaCommand::new(Timestamp::new(7, 0), other)
            .encode()
            .unwrap();
        assert!(in_command(FIRST_RANGE_ID, &plain).is_none());
    }

    #[test]
    fn pd_540_split_then_merge_replace_older_entries_and_are_idempotent() {
        let e = engine();
        let (r1, r2) = initial(&e);
        assert_eq!(entries(&e), [r1.clone(), r2.clone()]);
        // Range 2 splits at db5: both sides g2.
        let left = desc(2, 2, &db(2), &db(5));
        let right = desc(3, 2, &db(5), &[]);
        apply(&e, &[left.clone(), right.clone()]);
        assert_eq!(entries(&e), [r1.clone(), left.clone(), right.clone()]);
        // The same update again writes nothing.
        assert!(
            resolve(&e.engine, &[left.clone(), right.clone()])
                .unwrap()
                .is_empty()
        );
        // They merge back: g3 replaces both, no tombstone needed.
        let merged = desc(2, 3, &db(2), &[]);
        apply(&e, &[merged.clone()]);
        assert_eq!(entries(&e), [r1, merged]);
    }

    #[test]
    fn pd_540_out_of_order_generations_never_replace_a_newer_entry() {
        let e = engine();
        let (r1, _) = initial(&e);
        let left = desc(2, 2, &db(2), &db(5));
        let right = desc(3, 2, &db(5), &[]);
        let merged = desc(2, 3, &db(2), &[]);
        // The merge's update lands first, the split's (older) after it: dropped whole.
        apply(&e, &[merged.clone()]);
        apply(&e, &[left.clone(), right.clone()]);
        assert_eq!(entries(&e), [r1.clone(), merged.clone()]);
        // One side alone, late (a lagging re-assertion): dropped too.
        apply(&e, &[right]);
        apply(&e, &[left]);
        assert_eq!(entries(&e), [r1.clone(), merged.clone()]);
        // A newer generation of range 1 itself (a replica change) replaces its entry only.
        let r1b = desc(1, 2, &[], &db(2));
        apply(&e, &[r1b.clone()]);
        assert_eq!(entries(&e), [r1b, merged]);
    }

    #[test]
    fn pd_540_merge_and_split_race_of_neighbours_converges_in_any_order() {
        // From [db2, db5) g2 (range 2) and [db5, ∅) g2 (range 3): range 3 splits at db8 (g3
        // each side), then range 2 merges with [db5, db8) (g4). Every order of the two updates
        // ends with the newest layout.
        let r2 = desc(2, 2, &db(2), &db(5));
        let r3 = desc(3, 2, &db(5), &[]);
        let split = vec![desc(3, 3, &db(5), &db(8)), desc(4, 3, &db(8), &[])];
        let merge = vec![desc(2, 4, &db(2), &db(8))];
        let want = vec![desc(1, 1, &[], &db(2)), merge[0].clone(), split[1].clone()];
        for order in [[&split, &merge], [&merge, &split]] {
            let e = engine();
            initial(&e);
            apply(&e, &[r2.clone(), r3.clone()]);
            for update in order {
                apply(&e, update);
            }
            assert_eq!(entries(&e), want, "order {order:?}");
        }
        // Negative control: without the generation check the late split would overwrite the
        // merged range's entry with range 3's older half.
        let e = engine();
        initial(&e);
        apply(&e, &[r2, r3]);
        apply(&e, &merge);
        let mut blind = WriteBatch::new();
        for d in &split {
            blind.put(&meta1_key(&d.end), d.encode());
        }
        e.engine.write(&blind).unwrap();
        let holder = entries(&e).into_iter().find(|d| d.contains_key(&db(6)));
        assert_eq!(holder.map(|d| (d.range_id, d.generation)), Some((3, 3)));
        assert_ne!(entries(&e), want);
    }

    #[test]
    fn pd_540_stale_entries_finds_what_meta1_lacks() {
        let e = engine();
        let (r1, r2) = initial(&e);
        assert!(
            stale_entries(&*e.engine, &[r1.clone(), r2.clone()])
                .unwrap()
                .is_empty()
        );
        // The split applied, its update lost: both new descriptors are stale.
        let left = desc(2, 2, &db(2), &db(5));
        let right = desc(3, 2, &db(5), &[]);
        assert_eq!(
            stale_entries(&*e.engine, &[left.clone(), right.clone()]).unwrap(),
            [left.clone(), right.clone()]
        );
        // Only the right side re-asserted so far: a gap over [db2, db5) (RGN-3003 to its
        // readers, module docs), then the left side closes it.
        apply(&e, &[right.clone()]);
        assert!(entries(&e).iter().all(|d| !d.contains_key(&db(3))));
        assert_eq!(
            stale_entries(&*e.engine, &[left.clone(), right.clone()]).unwrap(),
            [left.clone()]
        );
        apply(&e, &[left.clone()]);
        assert_eq!(entries(&e), [r1, left.clone(), right]);
        // A replica lagging behind a newer entry has nothing to re-assert.
        assert!(stale_entries(&*e.engine, &[r2]).unwrap().is_empty());
    }
}
