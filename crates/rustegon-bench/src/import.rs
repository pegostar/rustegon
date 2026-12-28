// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! BM-BLK-02: the bulk import fast path (SST ingest; bulk-import.md, NFR-PERF-009 ≥ 250 MiB/s
//! of 1 KiB documents on REF-1N).
//!
//! The harness drives `EmbeddedDb::start_fast_import` on a fresh store, in process, so it
//! measures the engine path (sort, spill, sideload, ingest, publish) and not the gRPC stream.
//! Throughput is the stored document bytes (`RDoc`, as `ImportResponse.bytes`) divided by the
//! wall time from `start_fast_import` to the end of `finish` (the publish). Documents are built
//! inside the timed loop (one `_id` and a fixed payload), which is cheap next to the import.

use std::{path::Path, sync::Arc};

use rustegon_catalog::{CollectionSpec, DatabaseOptions};
use rustegon_common::Error;
use rustegon_doc::{Document, Value};
use rustegon_engine::embedded::{EmbeddedDb, FastImportOptions, ImportTarget};
use rustegon_sim_api::{Clock, FileSystem, Rng};
use serde::{Deserialize, Serialize};

/// A workload definition (`bench/workloads/bm-blk-*.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    /// Benchmark id, `BM-BLK-02`.
    pub id: String,
    /// Documents imported.
    pub documents: u64,
    /// Bytes of the string payload of each document (the stored document is a few bytes more).
    pub payload_size: usize,
    /// The payload is random text instead of one repeated character, so the SST codecs cannot
    /// shrink it and the run and store files are as large as the documents. Off (the default,
    /// BM-BLK-02 as defined): the payload compresses about 30:1 and the benchmark is CPU bound.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub random_payload: bool,
    /// Overrides `import.sort_buffer` (bytes): a small buffer gives a small import the number
    /// of runs of a large one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_buffer: Option<usize>,
    /// Overrides `import.ingest_group_bytes`: the files of one group are copied into the store
    /// side by side, so a larger group gives the copy more threads (PD-333).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_group_bytes: Option<u64>,
}

/// Bytes of random text the random payloads are cut from: far more than any codec window, so
/// two documents near each other share nothing.
const RANDOM_POOL: usize = 64 << 20;

/// What one run measured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunResult {
    /// The workload as run.
    pub workload: Workload,
    /// Documents published.
    pub documents: u64,
    /// Stored document bytes (`RDoc`).
    pub bytes: u64,
    /// Average stored document size.
    pub document_bytes: f64,
    /// Sideloaded SSTs ingested.
    pub files: u64,
    /// `start_fast_import` to the end of the publish.
    pub seconds: f64,
    /// Of `seconds`: `finish` alone (last spill, merge, ingest, publish).
    pub finish_seconds: f64,
    /// Of `seconds`, by phase (`FastImportTimings`; the rest is the per-document work of
    /// `add`): sorting buffers and writing runs.
    pub spill_seconds: f64,
    /// Runs to sideloaded SSTs.
    pub sideload_seconds: f64,
    /// Ingest commands (check, copy into the store, install).
    pub ingest_seconds: f64,
    /// Publish transaction.
    pub publish_seconds: f64,
    /// Flush and removal of the import files.
    pub cleanup_seconds: f64,
    /// `bytes / seconds` in MiB/s (the NFR-PERF-009 metric).
    pub mib_per_second: f64,
    /// Documents per second.
    pub documents_per_second: f64,
}

/// Runs `workload` on a fresh store in `dir` (which must not hold one).
///
/// # Errors
/// Any engine error of the open, the import or the publish.
pub fn run(
    fs: &Arc<dyn FileSystem>,
    clock: &Arc<dyn Clock>,
    rng: &Arc<dyn Rng>,
    dir: &Path,
    workload: &Workload,
) -> Result<RunResult, Error> {
    let db = Arc::new(EmbeddedDb::open(
        Arc::clone(fs),
        dir,
        Arc::clone(clock),
        Arc::clone(rng),
    )?);
    db.create_database("bench", &DatabaseOptions::default())?;
    let target = ImportTarget::Create {
        spec: CollectionSpec::document("docs"),
        indexes: Vec::new(),
    };
    let size = workload.payload_size;
    let pool: String = if workload.random_payload {
        // No more than the documents need (a small run does not pay for the whole pool).
        let needed = usize::try_from(workload.documents)
            .unwrap_or(usize::MAX)
            .saturating_mul(size);
        let mut bytes = vec![0u8; needed.min(RANDOM_POOL).max(2 * size)];
        rng.fill_bytes(&mut bytes);
        bytes
            .iter()
            .map(|b| char::from(b'0' + (b & 0x3f)))
            .collect()
    } else {
        "x".repeat(size)
    };
    let mut options = FastImportOptions::default();
    if let Some(bytes) = workload.sort_buffer {
        options.sort_buffer = bytes;
    }
    if let Some(bytes) = workload.ingest_group_bytes {
        options.ingest_group_bytes = bytes;
    }
    let start = clock.monotonic();
    let mut import = db.start_fast_import("bench", "docs", &target, options)?;
    let mut at = 0;
    for id in 0..workload.documents {
        let mut d = Document::new();
        d.insert("_id", Value::Int64(i64::try_from(id).unwrap_or(i64::MAX)));
        d.insert("payload", Value::String(pool[at..at + size].to_owned()));
        // The next slice of the pool; always the whole of a one-payload pool.
        at = if at + 2 * size <= pool.len() {
            at + size
        } else {
            0
        };
        import.add(&d)?;
    }
    let finish_start = clock.monotonic();
    let outcome = import.finish()?;
    let end = clock.monotonic();
    let seconds = end.saturating_sub(start).as_secs_f64();
    #[allow(clippy::cast_precision_loss)]
    let (bytes, docs) = (outcome.bytes as f64, outcome.documents as f64);
    Ok(RunResult {
        workload: workload.clone(),
        documents: outcome.documents,
        bytes: outcome.bytes,
        document_bytes: if docs > 0.0 { bytes / docs } else { 0.0 },
        files: outcome.files,
        seconds,
        finish_seconds: end.saturating_sub(finish_start).as_secs_f64(),
        spill_seconds: outcome.timings.spill.as_secs_f64(),
        sideload_seconds: outcome.timings.sideload.as_secs_f64(),
        ingest_seconds: outcome.timings.ingest.as_secs_f64(),
        publish_seconds: outcome.timings.publish.as_secs_f64(),
        cleanup_seconds: outcome.timings.cleanup.as_secs_f64(),
        mib_per_second: bytes / f64::from(1u32 << 20) / seconds,
        documents_per_second: docs / seconds,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    use rustegon_sim::{
        SimFileSystem,
        workload::{clock::SimClock, rng::SimRng},
    };

    use super::*;

    #[test]
    fn bm_blk_02_small_run_imports_every_document() {
        let fs: Arc<dyn FileSystem> = Arc::new(SimFileSystem::new());
        let clock: Arc<dyn Clock> = Arc::new(SimClock::new(
            Duration::from_secs(1_000_000),
            Duration::from_micros(10),
            Duration::from_micros(10),
        ));
        let rng: Arc<dyn Rng> = Arc::new(SimRng::new(1));
        let workload = Workload {
            id: "BM-BLK-02".into(),
            documents: 500,
            payload_size: 1000,
            random_payload: true,
            sort_buffer: Some(64 << 10),
            ingest_group_bytes: Some(1 << 20),
        };
        let r = run(&fs, &clock, &rng, Path::new("/store"), &workload).unwrap();
        assert_eq!(r.documents, 500);
        assert!(r.document_bytes >= 1000.0, "{r:?}");
        assert!(r.files >= 1 && r.mib_per_second > 0.0, "{r:?}");
    }
}
