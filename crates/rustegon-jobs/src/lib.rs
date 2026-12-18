// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Durable jobs framework and job implementation registry (database-engine.md §7; PD-755).
//!
//! Jobs live in `/sys/jobs` (`0x02 'o' ‖ id`, [`record`]); a node runs one only while it holds
//! its lease ([`jobs`]); handlers per kind run claimed jobs and renew the lease as they go
//! ([`runner`]). The store is abstract ([`JobStore`]): `rustegon-backup` and `rustegon-server`
//! provide it over the engine's system transactions.

pub mod jobs;
pub mod record;
pub mod runner;

pub use jobs::{JobStore, JobTxn, Jobs, LEASE_DURATION, LEASE_RENEW_INTERVAL, hex};
pub use record::{
    JOB_FORMAT, JobRecord, JobState, PROGRESS_DONE, decode_job, encode_job, job_key, job_prefix,
};
pub use runner::{JobContext, JobHandler, run_once};
