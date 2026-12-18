// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The engine backend of `BackupService` (FR-BKP-001/003/007; PD-063, PD-064, PD-083; M13a
//! lane BE): online physical backups and local snapshots through
//! [`rustegon_backup::PhysicalBackups`], the logical dump and restore through
//! [`super::backup_logical`] (lane BG, PD-067, PD-084). `rustegond` installs it with
//! [`crate::services::Services::with_backup_backend`].
//!
//! The trait lives in this crate and the physical machinery in `rustegon-backup` (which cannot
//! depend on the server), so this file only adapts: it turns the executor's [`CancelToken`]
//! into the fence's cancel check and the manifests into the service's types.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use rustegon_backup::{BackupId, Destination, Manifest, PhysicalBackups};
use rustegon_common::Error;
use rustegon_engine::{
    EmbeddedDb, FastImportOptions,
    embedded::{CancelCheck, ImportOptions},
};

use super::{
    Warning,
    backup::{
        BackupBackend, BackupJobStatus, CreatedBackup, DumpScope, DumpSink, DumpSource,
        DumpSummary, LogicalRestoreOptions, LogicalRestoreSummary, SnapshotInfo, SnapshotName,
        rfc3339_unix_ms,
    },
    backup_logical,
};
use crate::CancelToken;

/// The engine backend (module docs).
pub struct EngineBackupBackend {
    db: Arc<EmbeddedDb>,
    physical: PhysicalBackups,
    /// Limits of the bulk import fast path the logical restore loads through (`[import]`).
    import: FastImportOptions,
}

impl std::fmt::Debug for EngineBackupBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineBackupBackend")
            .field("physical", &self.physical)
            .finish_non_exhaustive()
    }
}

impl EngineBackupBackend {
    /// A backend over `db`, whose physical backups and snapshots `physical` takes (built over
    /// the same store).
    #[must_use]
    pub fn new(db: Arc<EmbeddedDb>, physical: PhysicalBackups) -> Self {
        Self {
            db,
            physical,
            import: FastImportOptions::default(),
        }
    }

    /// The `[import]` limits of the logical restore's fast path (FR-BLK-002).
    #[must_use]
    pub fn with_import_options(mut self, import: FastImportOptions) -> Self {
        self.import = import;
        self
    }
}

/// The fence polls this: a client that went away or a request past its deadline stops the
/// backup (RGN-5005).
fn cancel_check(cancel: &CancelToken) -> CancelCheck {
    let token = cancel.clone();
    Arc::new(move || token.is_cancelled())
}

fn snapshot_info(m: &Manifest) -> SnapshotInfo {
    let ms = u64::try_from(rfc3339_unix_ms(&m.created_at)).unwrap_or(0);
    SnapshotInfo {
        name: m.backup_id.clone(),
        created_at: SystemTime::UNIX_EPOCH + Duration::from_millis(ms),
        consistency: m.consistency,
        file_count: m.files.len() as u64,
        total_bytes: m.total_bytes(),
    }
}

fn snapshot_id(name: &SnapshotName) -> Result<BackupId, Error> {
    // Same character rule as backup ids, so this never fails for a validated name.
    Ok(BackupId::parse(name.as_str())?)
}

fn job_status(r: &rustegon_jobs::JobRecord) -> BackupJobStatus {
    let state = match r.state {
        rustegon_jobs::JobState::Pending => "pending",
        rustegon_jobs::JobState::Running => "running",
        rustegon_jobs::JobState::Succeeded => "succeeded",
        rustegon_jobs::JobState::Failed => "failed",
        rustegon_jobs::JobState::Cancelled => "cancelled",
    };
    // Both job kinds carry the backup's id in their payload.
    let backup_id = serde_json::from_slice::<serde_json::Value>(&r.payload)
        .ok()
        .and_then(|p| {
            p.get("backup_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    BackupJobStatus {
        job_id: rustegon_jobs::hex(&r.id),
        kind: r.kind.clone(),
        state: state.to_owned(),
        progress: u32::from(r.progress),
        error: r.error.clone(),
        backup_id,
    }
}

impl EngineBackupBackend {
    /// A node backup to `dest` started by a schedule (PD-765): as `CreateBackup`, without a
    /// request to cancel it. Returns the backup's id.
    ///
    /// # Errors
    /// Engine and destination errors.
    pub fn scheduled_backup(&self, dest: &dyn Destination) -> Result<String, Error> {
        let never: rustegon_engine::embedded::CancelCheck = Arc::new(|| false);
        Ok(self
            .physical
            .create_backup(dest, &never)?
            .manifest
            .backup_id)
    }

    /// Whether the store runs in cluster mode.
    #[must_use]
    pub fn is_cluster(&self) -> bool {
        self.db.is_cluster()
    }

    /// The schedules of this store (PD-765).
    #[must_use]
    pub fn schedules(
        &self,
    ) -> rustegon_backup::schedule::Schedules<rustegon_backup::job_store::EngineJobStore> {
        rustegon_backup::schedule::Schedules(rustegon_backup::job_store::EngineJobStore(
            Arc::clone(&self.db),
        ))
    }
}

impl BackupBackend for EngineBackupBackend {
    fn start_cluster_backup(
        &self,
        request: &rustegon_backup::cluster::ClusterBackupRequest,
        created_by: &str,
        now_ms: i64,
        rng: &dyn rustegon_sim_api::Rng,
    ) -> Result<[u8; 16], Error> {
        if !self.db.is_cluster() {
            return Err(Error::new(
                rustegon_common::ErrorCode::PreconditionFailed,
                "a cluster backup needs cluster mode; use CreateBackup on a single node",
            )
            .with_detail("reason", "single_node"));
        }
        let jobs = rustegon_jobs::Jobs::new(rustegon_backup::job_store::EngineJobStore(
            Arc::clone(&self.db),
        ));
        rustegon_backup::cluster::start_cluster_backup(&jobs, request, created_by, now_ms, rng)
    }

    fn start_cluster_restore(
        &self,
        request: &rustegon_backup::cluster_restore::ClusterRestoreRequest,
        created_by: &str,
        now_ms: i64,
        rng: &dyn rustegon_sim_api::Rng,
    ) -> Result<[u8; 16], Error> {
        if !self.db.is_cluster() {
            return Err(Error::new(
                rustegon_common::ErrorCode::PreconditionFailed,
                "a cluster restore runs as a job of cluster mode",
            )
            .with_detail("reason", "single_node"));
        }
        let jobs = rustegon_jobs::Jobs::new(rustegon_backup::job_store::EngineJobStore(
            Arc::clone(&self.db),
        ));
        rustegon_backup::cluster_restore::start_cluster_restore(
            &jobs, request, created_by, now_ms, rng,
        )
    }

    fn create_schedule(
        &self,
        record: &rustegon_backup::schedule::ScheduleRecord,
    ) -> Result<(), Error> {
        record.validate(self.db.is_cluster())?;
        self.schedules().create(record)
    }

    fn list_schedules(&self) -> Result<Vec<rustegon_backup::schedule::ScheduleRecord>, Error> {
        self.schedules().list()
    }

    fn delete_schedule(&self, name: &str) -> Result<(), Error> {
        self.schedules().delete(name)
    }

    fn backup_job(&self, id: &[u8; 16]) -> Result<BackupJobStatus, Error> {
        if !self.db.is_cluster() {
            return Err(Error::new(
                rustegon_common::ErrorCode::PreconditionFailed,
                "backup jobs run in cluster mode only",
            )
            .with_detail("reason", "single_node"));
        }
        let jobs = rustegon_jobs::Jobs::new(rustegon_backup::job_store::EngineJobStore(
            Arc::clone(&self.db),
        ));
        let record = jobs.get(id)?;
        if record.kind != rustegon_backup::cluster::CLUSTER_BACKUP_KIND
            && record.kind != rustegon_backup::cluster_restore::CLUSTER_RESTORE_KIND
        {
            return Err(Error::new(
                rustegon_common::ErrorCode::NotFound,
                "no backup job with this id",
            ));
        }
        Ok(job_status(&record))
    }

    fn create_backup(
        &self,
        dest: &dyn Destination,
        cancel: &CancelToken,
    ) -> Result<CreatedBackup, Error> {
        let created = self.physical.create_backup(dest, &cancel_check(cancel))?;
        Ok(CreatedBackup {
            manifest: created.manifest,
            warnings: created
                .warnings
                .into_iter()
                .map(|w| Warning {
                    kind: w.code.to_owned(),
                    message: w.message,
                    details: std::collections::BTreeMap::new(),
                })
                .collect(),
        })
    }

    fn create_snapshot(
        &self,
        name: &SnapshotName,
        cancel: &CancelToken,
    ) -> Result<SnapshotInfo, Error> {
        let manifest = self
            .physical
            .create_snapshot(&snapshot_id(name)?, &cancel_check(cancel))?;
        Ok(snapshot_info(&manifest))
    }

    fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>, Error> {
        Ok(self
            .physical
            .list_snapshots()?
            .iter()
            .map(snapshot_info)
            .collect())
    }

    fn delete_snapshot(&self, name: &SnapshotName) -> Result<bool, Error> {
        self.physical.delete_snapshot(&snapshot_id(name)?)
    }

    fn dump(
        &self,
        scope: &DumpScope,
        sink: &mut dyn DumpSink,
        cancel: &CancelToken,
    ) -> Result<DumpSummary, Error> {
        backup_logical::dump(&self.db, scope, sink, cancel)
    }

    fn logical_restore(
        &self,
        options: &LogicalRestoreOptions,
        source: &mut dyn DumpSource,
        cancel: &CancelToken,
    ) -> Result<LogicalRestoreSummary, Error> {
        backup_logical::logical_restore_with(
            &self.db,
            options,
            source,
            cancel,
            &ImportOptions::default(),
            &self.import,
        )
    }
}
