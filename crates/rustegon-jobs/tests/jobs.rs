// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Durable jobs over an in-memory store (database-engine.md §7; PD-755): the record format,
//! leases and adoption after a node stops renewing (TC-ENG-003), cancellation and the runner.

#![allow(
    clippy::unwrap_used,
    clippy::unnecessary_literal_bound,
    clippy::items_after_statements
)]

use std::{
    cell::Cell,
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
};

use rustegon_catalog::{CatalogRead, Mutation, ops::KvPairs};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value, rdoc};
use rustegon_jobs::{
    JobContext, JobHandler, JobRecord, JobState, JobStore, JobTxn, Jobs, LEASE_DURATION,
    decode_job, encode_job, job_key, run_once,
};

const RECORD: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/formats/job/1/record.bin"
);

/// A store whose transactions run one at a time and commit their buffered writes at once.
#[derive(Default)]
struct MemStore(Mutex<BTreeMap<Vec<u8>, Vec<u8>>>);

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
            .range(prefix.to_vec()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

impl JobTxn for MemTxn {
    fn apply(&mut self, mutations: Vec<Mutation>) -> Result<(), Error> {
        for m in mutations {
            match m {
                Mutation::Put { key, value } => self.data.insert(key, value),
                Mutation::Delete { key } => self.data.remove(&key),
            };
        }
        Ok(())
    }
}

impl JobStore for MemStore {
    fn transact<T>(
        &self,
        body: &mut dyn FnMut(&mut dyn JobTxn) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut data = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut txn = MemTxn { data: data.clone() };
        let value = body(&mut txn)?;
        *data = txn.data;
        Ok(value)
    }
}

fn sample() -> JobRecord {
    JobRecord {
        id: [9; 16],
        kind: "backup".into(),
        state: JobState::Running,
        lease_node: 2,
        lease_expiry_ms: 31_000,
        progress: 2_500,
        checkpoint: b"k5".to_vec(),
        payload: Vec::new(),
        created_by: "admin".into(),
        created_at_ms: 1_000,
        error: None,
    }
}

#[test]
fn pd_755_job_record_v1_matches_its_fixture_and_refuses_damage() {
    let key = job_key(&[9; 16]);
    assert_eq!(&key[..2], &[0x02, b'o']);
    let bytes = std::fs::read(RECORD).unwrap();
    assert_eq!(encode_job(&sample()).unwrap(), bytes);
    assert_eq!(decode_job(&key, &bytes).unwrap(), sample());
    assert!(decode_job(&key[..17], &bytes).is_err(), "short key");
    for cut in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(decode_job(&key, &bytes[..cut]).is_err(), "cut {cut}");
    }
    let doc = rdoc::decode(&bytes).unwrap();
    for (name, value) in [
        ("job_format", Value::Int64(2)),
        ("type", Value::String("index_build".into())),
        ("state", Value::String("paused".into())),
        ("progress", Value::Int64(10_001)),
        ("lease_node", Value::Int64(-1)),
        ("checkpoint", Value::String("k5".into())),
        ("error", Value::Int64(1)),
        ("extra", Value::Int64(1)),
    ] {
        let mut d: Document = doc.clone();
        d.insert(name, value);
        assert!(
            decode_job(&key, &rdoc::encode(&d).unwrap()).is_err(),
            "{name}"
        );
    }
}

/// TC-ENG-003: node 1 claims a job and stores a checkpoint, then stops renewing (killed). Its
/// lease keeps node 2 out until it expires; node 2 then adopts the job from the checkpoint,
/// and node 1's late renewal is refused.
#[test]
fn tc_eng_003_job_adopted_after_the_lease_expires_resumes_from_its_checkpoint() {
    let jobs = Jobs::new(MemStore::default());
    let lease = i64::try_from(LEASE_DURATION.as_millis()).unwrap();
    jobs.create([1; 16], "backup", b"dest".to_vec(), "admin", 0)
        .unwrap();
    assert_eq!(
        jobs.claim(1, &["index_backfill"], 0).unwrap(),
        None,
        "other kind"
    );
    let claimed = jobs.claim(1, &["backup"], 0).unwrap().unwrap();
    assert_eq!((claimed.state, claimed.lease_node), (JobState::Running, 1));
    jobs.renew(&[1; 16], 1, 5_000, 2_500, Some(b"k5")).unwrap();

    // Node 1 dies at 5 s: its lease runs to 35 s.
    assert_eq!(jobs.claim(2, &["backup"], 5_000 + lease - 1).unwrap(), None);
    let adopted = jobs.claim(2, &["backup"], 5_000 + lease).unwrap().unwrap();
    assert_eq!(adopted.lease_node, 2);
    assert_eq!(adopted.checkpoint, b"k5");
    assert_eq!(adopted.progress, 2_500);
    assert_eq!(adopted.payload, b"dest");

    let err = jobs
        .renew(&[1; 16], 1, 5_000 + lease, 3_000, None)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PreconditionFailed);
    let err = jobs
        .finish(&[1; 16], 1, 5_000 + lease, &Ok(()))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PreconditionFailed);
    let done = jobs.finish(&[1; 16], 2, 5_000 + lease, &Ok(())).unwrap();
    assert_eq!(done.state, JobState::Succeeded);
    assert_eq!(
        jobs.claim(3, &["backup"], i64::MAX).unwrap(),
        None,
        "terminal"
    );
}

#[test]
fn pd_755_a_cancelled_job_stops_its_runner_and_stays_cancelled() {
    let jobs = Jobs::new(MemStore::default());
    jobs.create([2; 16], "backup", Vec::new(), "admin", 0)
        .unwrap();
    jobs.claim(1, &["backup"], 0).unwrap().unwrap();
    assert_eq!(jobs.cancel(&[2; 16]).unwrap(), JobState::Cancelled);
    let err = jobs.renew(&[2; 16], 1, 1, 0, None).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled);
    assert_eq!(jobs.claim(2, &["backup"], i64::MAX).unwrap(), None);
    let err = jobs.cancel(&[3; 16]).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound);
    let err = jobs
        .create([2; 16], "backup", Vec::new(), "admin", 0)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
}

/// Steps through `checkpoints`, storing each; fails at `fail_at` if set.
struct Steps {
    fail_at: Option<usize>,
}

impl JobHandler for Steps {
    fn kind(&self) -> &str {
        "steps"
    }

    fn run(&self, ctx: &mut JobContext<'_>) -> Result<(), Error> {
        let from = ctx
            .record()
            .checkpoint
            .first()
            .map_or(0, |b| usize::from(*b));
        for step in from..4 {
            if self.fail_at == Some(step) {
                return Err(Error::new(
                    ErrorCode::Internal,
                    format!("step {step} failed"),
                ));
            }
            let next = u8::try_from(step + 1).unwrap();
            ctx.heartbeat(u16::from(next) * 2_500, Some(&[next]))?;
        }
        Ok(())
    }
}

#[test]
fn pd_755_runner_records_success_failure_and_a_lost_lease() {
    let jobs = Jobs::new(MemStore::default());
    let now = Cell::new(0_i64);
    let clock = || {
        now.set(now.get() + 1);
        now.get()
    };
    assert_eq!(
        run_once(&jobs, 1, &[&Steps { fail_at: None }], &clock).unwrap(),
        None
    );

    jobs.create([1; 16], "steps", Vec::new(), "admin", 0)
        .unwrap();
    let (id, state) = run_once(&jobs, 1, &[&Steps { fail_at: None }], &clock)
        .unwrap()
        .unwrap();
    assert_eq!((id, state), ([1; 16], JobState::Succeeded));
    let r = jobs.get(&id).unwrap();
    assert_eq!((r.progress, r.checkpoint.as_slice()), (10_000, &[4][..]));

    jobs.create([2; 16], "steps", Vec::new(), "admin", 0)
        .unwrap();
    let (_, state) = run_once(&jobs, 1, &[&Steps { fail_at: Some(2) }], &clock)
        .unwrap()
        .unwrap();
    assert_eq!(state, JobState::Failed);
    let r = jobs.get(&[2; 16]).unwrap();
    assert_eq!(r.checkpoint, [2], "the steps before the failure are kept");
    assert!(r.error.unwrap().contains("step 2 failed"));

    // Adopted while running: a clock jump past the lease lets node 2 take it over during
    // node 1's handler; node 1's next heartbeat fails and the job stays node 2's.
    jobs.create([3; 16], "steps", Vec::new(), "admin", 0)
        .unwrap();
    struct Adopted<'a>(&'a Jobs<MemStore>);
    impl JobHandler for Adopted<'_> {
        fn kind(&self) -> &str {
            "steps"
        }
        fn run(&self, ctx: &mut JobContext<'_>) -> Result<(), Error> {
            let later = ctx.record().lease_expiry_ms + 1_000_000;
            self.0
                .claim(2, &["steps"], later)?
                .ok_or_else(|| Error::new(ErrorCode::Internal, "node 2 could not adopt"))?;
            ctx.heartbeat(5_000, Some(&[2]))
        }
    }
    let (_, state) = run_once(&jobs, 1, &[&Adopted(&jobs)], &clock)
        .unwrap()
        .unwrap();
    assert_eq!(state, JobState::Running);
    assert_eq!(jobs.get(&[3; 16]).unwrap().lease_node, 2);
}
