// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-BKP-011 (retention part, PD-765): retention on a destination holding real node backups
//! deletes every object of the backups older than the retention, keeps the newest backup even
//! when it is old, removes an old backup left without `COMPLETE`, and keeps foreign objects.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::assert_is_empty)]

mod support;

use std::{path::Path, sync::Arc};

use rustegon_backup::{
    BACKUPS_DIR, Destination, LocalDestination, list, schedule::retention, write_backup,
};
use rustegon_sim::SimFileSystem;
use rustegon_sim_api::FileSystem as _;

const DAY_S: u64 = 86_400;
/// 2026-12-13 00:00 UTC.
const BASE_S: u64 = 20_800 * DAY_S;

#[test]
fn tc_bkp_011_retention_deletes_old_backups_and_keeps_the_newest() {
    let fs = Arc::new(SimFileSystem::new());
    for (rel, data) in support::staged(1000) {
        support::write_file(fs.as_ref(), &Path::new("/stage").join(rel), &data);
    }
    fs.create_dir_all(Path::new("/dest")).unwrap();
    let dest = LocalDestination::open(fs.clone(), std::path::PathBuf::from("/dest")).unwrap();
    // Backups on days 0, 1, 5 and 9.
    let ids: Vec<String> = [0, 1, 5, 9]
        .iter()
        .zip(1u8..)
        .map(|(day, seed)| {
            let b = support::new_backup(BASE_S + day * DAY_S, seed);
            write_backup(&dest, fs.as_ref(), Path::new("/stage"), &b).unwrap();
            b.id.to_string()
        })
        .collect();
    // An old directory without COMPLETE, and an object that is not a backup.
    let stale = support::new_backup(BASE_S + DAY_S / 2, 99).id.to_string();
    dest.put_bytes(&format!("{BACKUPS_DIR}/{stale}/manifest.json"), b"{}")
        .unwrap();
    dest.put_bytes("notes.txt", b"keep me").unwrap();

    // Day 10, keep 3 days: days 0, 1 and 5 go (5 < 10 - 3), 9 stays.
    let now_ms = i64::try_from((BASE_S + 10 * DAY_S) * 1000).unwrap();
    let mut deleted = retention::apply(&dest, now_ms, 3).unwrap();
    deleted.sort();
    let mut want = vec![
        ids[0].clone(),
        ids[1].clone(),
        ids[2].clone(),
        stale.clone(),
    ];
    want.sort();
    assert_eq!(deleted, want);
    let left: Vec<String> = list(&dest)
        .unwrap()
        .iter()
        .map(|b| b.id().to_owned())
        .collect();
    assert_eq!(left, [ids[3].clone()]);
    for id in deleted {
        assert!(
            dest.list(&format!("{BACKUPS_DIR}/{id}"))
                .unwrap()
                .is_empty(),
            "{id}"
        );
    }
    assert!(dest.exists("notes.txt").unwrap());

    // A year later the newest backup is still kept, and nothing else is there.
    let later = now_ms + 365 * 86_400_000;
    assert!(retention::apply(&dest, later, 1).unwrap().is_empty());
    assert_eq!(list(&dest).unwrap().len(), 1);
}
