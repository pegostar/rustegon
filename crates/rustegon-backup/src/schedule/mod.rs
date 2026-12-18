// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Backup schedules (FR-BKP-006, AC-BKP-005, PD-765; backup-restore.md §6 "Schedules and
//! retention as built").
//!
//! A schedule is a system record `0x02 'w' ‖ name` (JSON, format 1) read and written through
//! a [`JobStore`] (one serializable transaction per call, so every node of a cluster sees the
//! same schedules). Every node ticks: [`ScheduleRecord::due`] names the latest cron time not
//! fired yet, and [`Schedules::claim`] moves `last_fire_ms` to it only if no other node did,
//! so each cron time runs at most once. Retention is in [`retention`].

pub mod cron;
pub mod retention;

use rustegon_catalog::Mutation;
use rustegon_common::{Error, ErrorCode};
use rustegon_jobs::{JobStore, JobTxn};
use serde::{Deserialize, Serialize};

use self::cron::Cron;

/// Format of a schedule record.
pub const SCHEDULE_FORMAT_VERSION: u32 = 1;
/// A fire later than this is skipped and recorded as missed.
pub const GRACE_MS: i64 = 3_600_000;
/// Key prefix of schedule records.
const PREFIX: [u8; 2] = [0x02, b'w'];

/// A schedule (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleRecord {
    /// [`SCHEDULE_FORMAT_VERSION`].
    pub schedule_format: u32,
    /// 1–64 of `[A-Za-z0-9._-]`.
    pub name: String,
    /// Destination text, as given (path or URL).
    pub destination: String,
    /// Cron of full backups.
    pub full_cron: String,
    /// Cron of incremental backups (cluster mode only).
    #[serde(default)]
    pub incremental_cron: Option<String>,
    /// Databases of a cluster backup; empty = the whole cluster.
    #[serde(default)]
    pub databases: Vec<String>,
    /// Chains older than this are deleted (≥ 1).
    pub retention_days: u32,
    /// The principal that created it.
    pub created_by: String,
    /// Creation time (ms since the Unix epoch).
    pub created_at_ms: i64,
    /// The cron time last fired (or the creation time).
    pub last_fire_ms: i64,
    /// What the last fire did: a backup or job id, `missed`, or an error.
    #[serde(default)]
    pub last_outcome: Option<String>,
}

/// What a schedule should do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Nothing.
    No,
    /// Fire the cron time `at_ms`: a full backup, or an incremental one.
    Run {
        /// The cron time.
        at_ms: i64,
        /// Full (else incremental).
        full: bool,
    },
    /// The cron time `at_ms` is more than [`GRACE_MS`] late: skip it.
    Missed {
        /// The cron time.
        at_ms: i64,
    },
}

fn invalid(field: &str, msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidArgument, msg).with_detail("field", field)
}

fn minutes(ms: i64) -> i64 {
    ms.div_euclid(60_000)
}

impl ScheduleRecord {
    /// Checks the fields; `cluster` = the node runs in cluster mode.
    ///
    /// # Errors
    /// RGN-1001 naming the field.
    pub fn validate(&self, cluster: bool) -> Result<(), Error> {
        let name_ok = (1..=64).contains(&self.name.len())
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !name_ok {
            return Err(invalid("name", "1-64 characters of [A-Za-z0-9._-]"));
        }
        if self.destination.trim().is_empty() {
            return Err(invalid("destination", "a destination is required"));
        }
        Cron::parse(&self.full_cron).map_err(|e| invalid("full_cron", e))?;
        if let Some(c) = &self.incremental_cron {
            if !cluster {
                return Err(invalid(
                    "incremental_cron",
                    "node backups have no incremental chain: incremental schedules need \
                     cluster mode",
                ));
            }
            Cron::parse(c).map_err(|e| invalid("incremental_cron", e))?;
        }
        if !cluster && !self.databases.is_empty() {
            return Err(invalid(
                "databases",
                "a node backup holds every database: database scopes need cluster mode",
            ));
        }
        if self.retention_days == 0 {
            return Err(invalid(
                "retention_days",
                "retention_days must be at least 1",
            ));
        }
        Ok(())
    }

    fn crons(&self) -> (Option<Cron>, Option<Cron>) {
        (
            Cron::parse(&self.full_cron).ok(),
            self.incremental_cron
                .as_deref()
                .and_then(|c| Cron::parse(c).ok()),
        )
    }

    /// What to do at `now_ms` (module docs; a full wins over an incremental at the same time).
    #[must_use]
    pub fn due(&self, now_ms: i64) -> Due {
        let (after, now) = (minutes(self.last_fire_ms), minutes(now_ms));
        let (full, incr) = self.crons();
        let f = full.and_then(|c| c.latest_in(after, now));
        let i = incr.and_then(|c| c.latest_in(after, now));
        let (at, is_full) = match (f, i) {
            (Some(f), Some(i)) if i > f => (i, false),
            (Some(f), _) => (f, true),
            (None, Some(i)) => (i, false),
            (None, None) => return Due::No,
        };
        let at_ms = at * 60_000;
        if now_ms - at_ms > GRACE_MS {
            Due::Missed { at_ms }
        } else {
            Due::Run {
                at_ms,
                full: is_full,
            }
        }
    }

    /// The next full and incremental cron times after `now_ms` (ms).
    #[must_use]
    pub fn next_times(&self, now_ms: i64) -> (Option<i64>, Option<i64>) {
        let (full, incr) = self.crons();
        let next = |c: Option<Cron>| {
            c.and_then(|c| c.next_after(minutes(now_ms)))
                .map(|m| m * 60_000)
        };
        (next(full), next(incr))
    }
}

/// The key of schedule `name`.
#[must_use]
pub fn schedule_key(name: &str) -> Vec<u8> {
    let mut key = PREFIX.to_vec();
    key.extend_from_slice(name.as_bytes());
    key
}

/// The record's bytes.
///
/// # Errors
/// Serialization errors (none in practice).
pub fn encode(r: &ScheduleRecord) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(r).map_err(|e| Error::new(ErrorCode::Internal, e.to_string()))
}

/// A record from its bytes.
///
/// # Errors
/// RGN-5007 for a newer format; RGN-5002 for a corrupt record.
pub fn decode(bytes: &[u8]) -> Result<ScheduleRecord, Error> {
    #[derive(Deserialize)]
    struct Version {
        schedule_format: u32,
    }
    let corrupt = |e: serde_json::Error| {
        Error::new(
            ErrorCode::StorageCorruption,
            format!("schedule record: {e}"),
        )
    };
    let v: Version = serde_json::from_slice(bytes).map_err(corrupt)?;
    if v.schedule_format > SCHEDULE_FORMAT_VERSION {
        return Err(Error::new(
            ErrorCode::VersionIncompatible,
            format!(
                "schedule record format {} is newer than this server reads \
                 ({SCHEDULE_FORMAT_VERSION})",
                v.schedule_format
            ),
        ));
    }
    serde_json::from_slice(bytes).map_err(corrupt)
}

fn load(t: &mut dyn JobTxn, name: &str) -> Result<Option<ScheduleRecord>, Error> {
    t.get(&schedule_key(name))?.map(|b| decode(&b)).transpose()
}

fn save(t: &mut dyn JobTxn, r: &ScheduleRecord) -> Result<(), Error> {
    t.apply(vec![Mutation::Put {
        key: schedule_key(&r.name),
        value: encode(r)?,
    }])
}

/// The schedules kept in a [`JobStore`].
#[derive(Debug, Clone)]
pub struct Schedules<S>(pub S);

impl<S: JobStore> Schedules<S> {
    /// Every schedule, by name.
    ///
    /// # Errors
    /// Store errors; corrupt or newer records.
    pub fn list(&self) -> Result<Vec<ScheduleRecord>, Error> {
        self.0.transact(&mut |t| {
            t.scan_prefix(&PREFIX)?
                .iter()
                .map(|(_, v)| decode(v))
                .collect()
        })
    }

    /// Stores a new schedule (validate it first).
    ///
    /// # Errors
    /// RGN-1031 for an existing name or destination; store errors.
    pub fn create(&self, record: &ScheduleRecord) -> Result<(), Error> {
        self.0.transact(&mut |t| {
            for (_, v) in t.scan_prefix(&PREFIX)? {
                let other = decode(&v)?;
                if other.name == record.name {
                    return Err(Error::new(
                        ErrorCode::AlreadyExists,
                        format!("backup schedule {} exists", record.name),
                    )
                    .with_detail("field", "name"));
                }
                if other.destination.trim() == record.destination.trim() {
                    return Err(Error::new(
                        ErrorCode::AlreadyExists,
                        format!(
                            "backup schedule {} already uses {}: one schedule per destination",
                            other.name, record.destination
                        ),
                    )
                    .with_detail("field", "destination"));
                }
            }
            save(t, record)
        })
    }

    /// Deletes schedule `name`.
    ///
    /// # Errors
    /// RGN-1030 for an unknown name; store errors.
    pub fn delete(&self, name: &str) -> Result<(), Error> {
        self.0.transact(&mut |t| {
            if load(t, name)?.is_none() {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("backup schedule {name} does not exist"),
                ));
            }
            t.apply(vec![Mutation::Delete {
                key: schedule_key(name),
            }])
        })
    }

    /// Takes the fire `at_ms` of `name`: moves `last_fire_ms` to it unless the schedule is gone
    /// or a node took that time (or a later one) already; `outcome` is recorded with it.
    /// Returns the schedule when this caller took the fire.
    ///
    /// # Errors
    /// Store errors (another node committing first surfaces as a conflict, which the caller
    /// treats as "not taken").
    pub fn claim(
        &self,
        name: &str,
        at_ms: i64,
        outcome: &str,
    ) -> Result<Option<ScheduleRecord>, Error> {
        self.0.transact(&mut |t| {
            let Some(mut r) = load(t, name)? else {
                return Ok(None);
            };
            if r.last_fire_ms >= at_ms {
                return Ok(None);
            }
            r.last_fire_ms = at_ms;
            r.last_outcome = Some(outcome.to_owned());
            save(t, &r)?;
            Ok(Some(r))
        })
    }

    /// Records the outcome of fire `at_ms` (ignored when a later fire was taken since).
    ///
    /// # Errors
    /// Store errors.
    pub fn set_outcome(&self, name: &str, at_ms: i64, outcome: &str) -> Result<(), Error> {
        self.0.transact(&mut |t| {
            if let Some(mut r) = load(t, name)?
                && r.last_fire_ms == at_ms
            {
                r.last_outcome = Some(outcome.to_owned());
                save(t, &r)?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, sync::Mutex};

    use rustegon_catalog::{CatalogRead, ops::KvPairs};

    use super::*;

    /// 2026-12-13 00:00 UTC (a Sunday), in ms.
    const SUN: i64 = 20_800 * 86_400_000;

    fn record(name: &str, dest: &str) -> ScheduleRecord {
        ScheduleRecord {
            schedule_format: 1,
            name: name.into(),
            destination: dest.into(),
            full_cron: "0 2 * * *".into(),
            incremental_cron: None,
            databases: Vec::new(),
            retention_days: 7,
            created_by: "admin".into(),
            created_at_ms: SUN,
            last_fire_ms: SUN,
            last_outcome: None,
        }
    }

    #[derive(Default)]
    struct Mem(Mutex<BTreeMap<Vec<u8>, Vec<u8>>>);

    struct MemTxn {
        data: BTreeMap<Vec<u8>, Vec<u8>>,
    }

    impl CatalogRead for MemTxn {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
            Ok(self.data.get(key).cloned())
        }
        fn scan_prefix(&self, prefix: &[u8]) -> Result<KvPairs, Error> {
            Ok(self
                .data
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect())
        }
    }

    impl JobTxn for MemTxn {
        fn apply(&mut self, mutations: Vec<Mutation>) -> Result<(), Error> {
            for m in mutations {
                match m {
                    Mutation::Put { key, value } => {
                        self.data.insert(key, value);
                    }
                    Mutation::Delete { key } => {
                        self.data.remove(&key);
                    }
                }
            }
            Ok(())
        }
    }

    impl JobStore for &Mem {
        fn transact<T>(
            &self,
            body: &mut dyn FnMut(&mut dyn JobTxn) -> Result<T, Error>,
        ) -> Result<T, Error> {
            let mut guard = self.0.lock().unwrap();
            let mut t = MemTxn {
                data: guard.clone(),
            };
            let out = body(&mut t)?;
            *guard = t.data;
            Ok(out)
        }
    }

    #[test]
    fn tc_bkp_011_due_picks_the_latest_time_and_skips_late_fires() {
        let mut r = record("n", "/b");
        r.full_cron = "0 2 * * SUN".into();
        r.incremental_cron = Some("0 * * * *".into());
        assert_eq!(r.due(SUN + 59 * 60_000), Due::No);
        // 02:00: full wins over the hourly incremental at the same minute.
        assert_eq!(
            r.due(SUN + 2 * 3_600_000 + 30_000),
            Due::Run {
                at_ms: SUN + 2 * 3_600_000,
                full: true
            }
        );
        r.last_fire_ms = SUN + 2 * 3_600_000;
        assert_eq!(
            r.due(SUN + 3 * 3_600_000 + 5_000),
            Due::Run {
                at_ms: SUN + 3 * 3_600_000,
                full: false
            }
        );
        // Several hourly times passed: the latest one runs (within the grace).
        assert_eq!(
            r.due(SUN + 5 * 3_600_000 + 60_000),
            Due::Run {
                at_ms: SUN + 5 * 3_600_000,
                full: false
            }
        );
        // A weekly full two hours late: missed.
        r.incremental_cron = None;
        assert_eq!(
            r.due(SUN + 7 * 86_400_000 + 4 * 3_600_000),
            Due::Missed {
                at_ms: SUN + 7 * 86_400_000 + 2 * 3_600_000
            }
        );
        let (full, incr) = r.next_times(SUN);
        assert_eq!((full, incr), (Some(SUN + 2 * 3_600_000), None));
    }

    #[test]
    fn tc_bkp_011_validation() {
        record("nightly", "/b").validate(false).unwrap();
        for bad in [record("", "/b"), record("a b", "/b"), record("n", " ")] {
            assert_eq!(
                bad.validate(false).unwrap_err().code(),
                ErrorCode::InvalidArgument,
                "{bad:?}"
            );
        }
        let mut r = record("n", "/b");
        r.incremental_cron = Some("0 * * * *".into());
        assert!(r.validate(false).is_err());
        r.validate(true).unwrap();
        r.retention_days = 0;
        assert!(r.validate(true).is_err());
        let mut r = record("n", "/b");
        r.full_cron = "0 0 30 2 *".into();
        assert!(r.validate(false).is_err());
        let mut r = record("n", "/b");
        r.databases = vec!["shop".into()];
        assert!(r.validate(false).is_err());
        r.validate(true).unwrap();
    }

    #[test]
    fn tc_bkp_011_store_create_list_claim_delete() {
        let mem = Mem::default();
        let s = Schedules(&mem);
        s.create(&record("a", "/b1")).unwrap();
        assert_eq!(
            s.create(&record("a", "/b2")).unwrap_err().code(),
            ErrorCode::AlreadyExists
        );
        assert_eq!(
            s.create(&record("b", "/b1")).unwrap_err().code(),
            ErrorCode::AlreadyExists,
            "one schedule per destination"
        );
        s.create(&record("b", "/b2")).unwrap();
        assert_eq!(s.list().unwrap().len(), 2);
        // The first claim of a time wins; a second one (another node) gets nothing.
        let t = SUN + 2 * 3_600_000;
        assert!(s.claim("a", t, "running").unwrap().is_some());
        assert!(s.claim("a", t, "running").unwrap().is_none());
        s.set_outcome("a", t, "backup x").unwrap();
        s.set_outcome("a", t - 1, "stale").unwrap();
        let a = s
            .list()
            .unwrap()
            .into_iter()
            .find(|r| r.name == "a")
            .unwrap();
        assert_eq!(
            (a.last_fire_ms, a.last_outcome.as_deref()),
            (t, Some("backup x"))
        );
        s.delete("a").unwrap();
        assert_eq!(s.delete("a").unwrap_err().code(), ErrorCode::NotFound);
        assert!(s.claim("a", t + 1, "x").unwrap().is_none());
    }

    /// Format 1 fixture: decodes to the record it was written from; a newer format is RGN-5007.
    #[test]
    fn tc_bkp_011_record_format_1_fixture() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/formats/backup-schedule/1/record.json");
        let mut want = record("nightly", "s3://acme-backups/rustegon");
        want.incremental_cron = Some("0 * * * *".into());
        want.databases = vec!["shop".into()];
        want.retention_days = 30;
        want.last_outcome = Some("job 0123456789abcdef0123456789abcdef".into());
        if std::env::var("RGN_FIXTURES_BLESS").as_deref() == Ok("1") {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, serde_json::to_string_pretty(&want).unwrap() + "\n").unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(decode(&bytes).unwrap(), want);
        let newer = String::from_utf8(bytes)
            .unwrap()
            .replace("\"schedule_format\": 1", "\"schedule_format\": 2");
        assert_eq!(
            decode(newer.as_bytes()).unwrap_err().code(),
            ErrorCode::VersionIncompatible
        );
    }
}
