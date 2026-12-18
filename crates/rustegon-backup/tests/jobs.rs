// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Durable jobs stored in the engine (PD-755; TC-ENG-003): the lease rules of `rustegon-jobs`
//! over `EngineJobStore`, records surviving a reopen of the store.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use rustegon_backup::job_store::EngineJobStore;
use rustegon_common::ErrorCode;
use rustegon_engine::EmbeddedDb;
use rustegon_jobs::{JobState, Jobs, LEASE_DURATION};
use rustegon_sim_api::{OsRng, StdFileSystem, SystemClock};

fn open(dir: &std::path::Path) -> Arc<EmbeddedDb> {
    Arc::new(
        EmbeddedDb::open(
            Arc::new(StdFileSystem),
            dir,
            Arc::new(SystemClock::new()),
            Arc::new(OsRng),
        )
        .unwrap(),
    )
}

/// TC-ENG-003 over the engine: node 1 claims a job and checkpoints, stops renewing; after a
/// reopen of the store (the record is durable) node 2 adopts it only once the lease expired,
/// resumes from the checkpoint, and node 1's late renewal is refused.
#[test]
fn tc_eng_003_engine_job_survives_a_reopen_and_is_adopted_after_its_lease() {
    let dir = tempfile::tempdir().unwrap();
    let lease = i64::try_from(LEASE_DURATION.as_millis()).unwrap();
    {
        let jobs = Jobs::new(EngineJobStore(open(dir.path())));
        jobs.create([5; 16], "backup", b"s3://b".to_vec(), "admin", 0)
            .unwrap();
        jobs.claim(1, &["backup"], 0).unwrap().unwrap();
        jobs.renew(&[5; 16], 1, 1_000, 4_000, Some(b"span-7"))
            .unwrap();
    }
    let jobs = Jobs::new(EngineJobStore(open(dir.path())));
    let kept = jobs.get(&[5; 16]).unwrap();
    assert_eq!((kept.state, kept.lease_node), (JobState::Running, 1));
    assert_eq!(jobs.claim(2, &["backup"], 1_000 + lease - 1).unwrap(), None);
    let adopted = jobs.claim(2, &["backup"], 1_000 + lease).unwrap().unwrap();
    assert_eq!(adopted.checkpoint, b"span-7");
    assert_eq!(adopted.payload, b"s3://b");
    let err = jobs
        .renew(&[5; 16], 1, 1_000 + lease, 5_000, None)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PreconditionFailed);
    let done = jobs
        .finish(&[5; 16], 2, 1_000 + lease, &Err("destination gone".into()))
        .unwrap();
    assert_eq!(done.state, JobState::Failed);
    assert_eq!(jobs.list().unwrap().len(), 1);
}
