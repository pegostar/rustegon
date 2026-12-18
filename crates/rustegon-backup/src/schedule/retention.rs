// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Retention of a schedule's destination (PD-765; backup-restore.md §6): complete backups are
//! grouped into chains (a node backup alone; a cluster full with the incrementals continuing
//! it); a chain whose newest backup is older than the retention is deleted, never the newest
//! chain; backups without `COMPLETE` whose id time is older are deleted too; unreadable
//! complete backups are left alone. Deleting removes `COMPLETE` first, so a half-deleted
//! backup is never listed again.

use std::collections::BTreeMap;

use rustegon_common::Error;

use crate::{
    BACKUPS_DIR, COMPLETE_FILE,
    any::{AnyListing, list_any},
    archive::ArchiveKind,
    dest::{Destination, join_key},
    id::civil_from_days,
};

/// One complete backup as retention sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Backup id.
    pub id: String,
    /// Creation time (ms since the Unix epoch).
    pub created_ms: i64,
    /// The backup an incremental continues.
    pub previous: Option<String>,
}

/// Days since 1970-01-01 of a proleptic Gregorian date (inverse of `civil_from_days`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn num(s: &str) -> Option<i64> {
    s.parse().ok()
}

fn to_ms(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<i64> {
    let (mo, d) = (u32::try_from(mo).ok()?, u32::try_from(d).ok()?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    // Round-trip check: refuses 31 April and the like.
    if civil_from_days(days) != (y, mo, d) {
        return None;
    }
    Some(((days * 24 + h) * 60 + mi) * 60_000 + s * 1000)
}

/// `yyyy-mm-ddThh:mm:ssZ` (the manifests' `created_at`) in ms.
#[must_use]
pub fn rfc3339_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[19] != b'Z' {
        return None;
    }
    to_ms(
        num(&s[0..4])?,
        num(&s[5..7])?,
        num(&s[8..10])?,
        num(&s[11..13])?,
        num(&s[14..16])?,
        num(&s[17..19])?,
    )
}

/// The time of an id `yyyymmddThhmmssZ-…` in ms (ids of other shapes have none).
#[must_use]
pub fn id_time_ms(id: &str) -> Option<i64> {
    let b = id.as_bytes();
    if b.len() < 16 || b[8] != b'T' || b[15] != b'Z' || !id.is_char_boundary(16) {
        return None;
    }
    to_ms(
        num(&id[0..4])?,
        num(&id[4..6])?,
        num(&id[6..8])?,
        num(&id[9..11])?,
        num(&id[11..13])?,
        num(&id[13..15])?,
    )
}

/// The ids to delete (module docs): `entries` the complete readable backups, `incomplete` the
/// ids of backups without `COMPLETE`.
#[must_use]
pub fn plan(
    entries: &[Entry],
    incomplete: &[String],
    now_ms: i64,
    retention_days: u32,
) -> Vec<String> {
    let cutoff = now_ms - i64::from(retention_days) * 86_400_000;
    let by_id: BTreeMap<&str, &Entry> = entries.iter().map(|e| (e.id.as_str(), e)).collect();
    let root_of = |e: &Entry| -> String {
        let mut cur = e;
        // Bounded by the number of entries, so a cycle in damaged manifests cannot loop.
        for _ in 0..entries.len() {
            match cur.previous.as_deref().and_then(|p| by_id.get(p)) {
                Some(prev) => cur = prev,
                None => break,
            }
        }
        cur.previous.clone().unwrap_or_else(|| cur.id.clone())
    };
    let mut chains: BTreeMap<String, (i64, Vec<String>)> = BTreeMap::new();
    for e in entries {
        let chain = chains.entry(root_of(e)).or_insert((i64::MIN, Vec::new()));
        chain.0 = chain.0.max(e.created_ms);
        chain.1.push(e.id.clone());
    }
    let newest = chains
        .iter()
        .max_by_key(|(root, (t, _))| (*t, (*root).clone()))
        .map(|(root, _)| root.clone());
    let mut out: Vec<String> = chains
        .into_iter()
        .filter(|(root, (t, _))| *t < cutoff && Some(root) != newest.as_ref())
        .flat_map(|(_, (_, ids))| ids)
        .collect();
    out.extend(
        incomplete
            .iter()
            .filter(|id| id_time_ms(id).is_some_and(|t| t < cutoff))
            .cloned(),
    );
    out.sort();
    out.dedup();
    out
}

/// The complete readable backups of `listing` as retention entries (a backup whose time cannot
/// be read is kept out, so it is never deleted).
#[must_use]
pub fn entries(listing: &AnyListing) -> Vec<Entry> {
    listing
        .backups
        .iter()
        .filter_map(|m| {
            Some(Entry {
                id: m.backup_id().to_owned(),
                created_ms: rfc3339_ms(m.created_at())?,
                previous: m.chain().and_then(|(_, p)| p.map(str::to_owned)),
            })
        })
        .collect()
}

/// Directory backups at `dest` holding objects but no `COMPLETE`, and not listed in `listing`
/// (an emptied directory left by a local destination is not a backup).
///
/// # Errors
/// Destination errors.
pub fn incomplete_ids(dest: &dyn Destination, listing: &AnyListing) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    for id in dest.list_children(BACKUPS_DIR)? {
        let listed = listing.backups.iter().any(|m| m.backup_id() == id)
            || listing.unreadable.iter().any(|(u, _)| u.as_str() == id);
        let prefix = join_key(&[BACKUPS_DIR, &id]);
        if !listed
            && !dest.exists(&join_key(&[&prefix, COMPLETE_FILE]))?
            && !dest.list(&prefix)?.is_empty()
        {
            out.push(id);
        }
    }
    Ok(out)
}

/// Deletes every object of backup `id`: its single-file forms and its directory, `COMPLETE`
/// first.
///
/// # Errors
/// Destination errors (what was deleted stays deleted; a retry finishes the job).
pub fn delete_backup(dest: &dyn Destination, id: &str) -> Result<(), Error> {
    for kind in [ArchiveKind::Bak, ArchiveKind::Node, ArchiveKind::Cluster] {
        dest.delete(&format!("{id}.{}", kind.extension()))?;
    }
    let prefix = join_key(&[BACKUPS_DIR, id]);
    dest.delete(&join_key(&[&prefix, COMPLETE_FILE]))?;
    for key in dest.list(&prefix)? {
        dest.delete(&key)?;
    }
    Ok(())
}

/// Applies retention to `dest` at `now_ms`; returns the deleted ids.
///
/// # Errors
/// Destination errors.
pub fn apply(
    dest: &dyn Destination,
    now_ms: i64,
    retention_days: u32,
) -> Result<Vec<String>, Error> {
    let listing = list_any(dest)?;
    let incomplete = incomplete_ids(dest, &listing)?;
    let doomed = plan(&entries(&listing), &incomplete, now_ms, retention_days);
    for id in &doomed {
        delete_backup(dest, id)?;
    }
    Ok(doomed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400_000;

    fn e(id: &str, day: i64, previous: Option<&str>) -> Entry {
        Entry {
            id: id.into(),
            created_ms: day * DAY,
            previous: previous.map(str::to_owned),
        }
    }

    #[test]
    fn tc_bkp_011_times_parse() {
        assert_eq!(rfc3339_ms("1970-01-02T00:00:01Z"), Some(DAY + 1000));
        assert_eq!(id_time_ms("19700102T000001Z-3fa85f64"), Some(DAY + 1000));
        assert_eq!(rfc3339_ms("2026-12-13T00:00:00Z"), Some(20_800 * DAY));
        for bad in [
            "",
            "2026-13-01T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-12-13 00:00:00Z",
        ] {
            assert_eq!(rfc3339_ms(bad), None, "{bad}");
        }
        assert_eq!(id_time_ms("manual-backup"), None);
    }

    /// Chains go together, the newest chain stays even when old, unparsable incomplete ids
    /// stay, old incomplete ids go.
    #[test]
    fn tc_bkp_011_retention_plan_by_chain() {
        let entries = [
            e("f1", 1, None),
            e("i1", 2, Some("f1")),
            e("f2", 5, None),
            e("i2", 9, Some("f2")),
            e("f3", 10, None),
        ];
        // Now = day 12, keep 3 days: cutoff day 9. Chain f1 (newest day 2) goes; chain f2
        // (newest day 9, not before the cutoff) and f3 stay.
        assert_eq!(plan(&entries, &[], 12 * DAY, 3), ["f1", "i1"]);
        // Keep 1 day: f2's chain goes too, f3 is the newest chain.
        assert_eq!(plan(&entries, &[], 12 * DAY, 1), ["f1", "f2", "i1", "i2"]);
        // Everything old: the newest chain is still kept.
        assert_eq!(plan(&entries, &[], 100 * DAY, 1), ["f1", "f2", "i1", "i2"]);
        let incomplete = [
            "19700103T000000Z-aaaaaaaa".to_owned(),
            "19700112T000000Z-bbbbbbbb".to_owned(),
            "other".to_owned(),
        ];
        assert_eq!(
            plan(&[], &incomplete, 12 * DAY, 3),
            ["19700103T000000Z-aaaaaaaa"]
        );
        // An incremental whose full is gone belongs to that full's chain.
        let orphans = [e("i9", 1, Some("gone")), e("f9", 50, None)];
        assert_eq!(plan(&orphans, &[], 60 * DAY, 3), ["i9"]);
    }
}
