// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The backup schedule ticker (PD-765, AC-BKP-005; backup-restore.md §6 "Schedules and
//! retention as built").
//!
//! Every `backup.schedule_tick_secs` the node reads the schedules and, for each one that is
//! due, takes the fire with `Schedules::claim` (a serializable transaction, so on a cluster
//! exactly one node takes each cron time), applies retention at the destination, then starts
//! the backup: a node backup on a single node, a `cluster_backup` job in cluster mode
//! (incremental from the newest complete cluster backup at the destination when an
//! incremental time fired). The outcome is written back to the schedule. The destination is
//! checked against the allowlist again at each fire (it may have changed since creation).

use std::{sync::Arc, time::Duration};

use rustegon_backup::{
    BackupId, Destination, DestinationPolicy, DestinationUrl,
    any::list_any,
    cluster::ClusterBackupRequest,
    cluster_manifest::Scope,
    schedule::{Due, ScheduleRecord, retention},
};
use rustegon_common::{Error, ErrorCode};
use rustegon_server::services::backup_engine::EngineBackupBackend;
use rustegon_sim_api::{Clock, Rng};

/// Opens a destination from its text.
pub(crate) type Open = dyn Fn(&str) -> Result<Box<dyn Destination>, Error> + Send + Sync;

/// What the ticker needs.
pub(crate) struct Scheduler {
    pub(crate) backend: Arc<EngineBackupBackend>,
    pub(crate) open: Arc<Open>,
    pub(crate) policy: DestinationPolicy,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) rng: Arc<dyn Rng>,
    pub(crate) tick: Duration,
}

fn now_ms(clock: &dyn Clock) -> i64 {
    clock
        .wall()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl Scheduler {
    /// Ticks until the task is aborted.
    pub(crate) async fn run(self) {
        let this = Arc::new(self);
        loop {
            this.clock.sleep(this.tick).await;
            let step = Arc::clone(&this);
            match tokio::task::spawn_blocking(move || step.tick_once()).await {
                Ok(Ok(())) => {}
                // Range 1 without a leaseholder, a transaction conflict: the next tick retries.
                Ok(Err(e)) => tracing::debug!(code = %e.code(), error = %e, "backup schedules"),
                Err(e) => tracing::error!(error = %e, "backup schedule task failed"),
            }
        }
    }

    /// One pass over the schedules.
    ///
    /// # Errors
    /// Reading the schedules failed.
    pub(crate) fn tick_once(&self) -> Result<(), Error> {
        let schedules = self.backend.schedules();
        for record in schedules.list()? {
            let now = now_ms(self.clock.as_ref());
            match record.due(now) {
                Due::No => {}
                Due::Missed { at_ms } => {
                    if schedules
                        .claim(&record.name, at_ms, "missed")
                        .ok()
                        .flatten()
                        .is_some()
                    {
                        tracing::warn!(schedule = %record.name, at_ms,
                            "backup schedule missed a run by more than an hour; skipped");
                    }
                }
                Due::Run { at_ms, full } => {
                    // Another node taking it first (or a conflict) means it is not ours.
                    let Some(taken) = schedules
                        .claim(&record.name, at_ms, "running")
                        .ok()
                        .flatten()
                    else {
                        continue;
                    };
                    let outcome = match self.fire(&taken, full, now) {
                        Ok(o) => {
                            tracing::info!(schedule = %taken.name, outcome = %o,
                                "scheduled backup started");
                            o
                        }
                        Err(e) => {
                            tracing::warn!(schedule = %taken.name, error = %e,
                                "scheduled backup failed");
                            format!("failed: {e}")
                        }
                    };
                    schedules.set_outcome(&taken.name, at_ms, &outcome)?;
                }
            }
        }
        Ok(())
    }

    /// Retention, then the backup of one fire; returns the outcome text.
    fn fire(&self, r: &ScheduleRecord, full: bool, now: i64) -> Result<String, Error> {
        let url = DestinationUrl::parse(&r.destination)?;
        self.policy.check(&url)?;
        let dest = (self.open)(&r.destination)?;
        match retention::apply(dest.as_ref(), now, r.retention_days) {
            Ok(deleted) if !deleted.is_empty() => {
                tracing::info!(schedule = %r.name, deleted = ?deleted, "backup retention applied");
            }
            Ok(_) => {}
            // A failed deletion must not cost the new backup.
            Err(e) => tracing::warn!(schedule = %r.name, error = %e, "backup retention failed"),
        }
        if !self.backend.is_cluster() {
            if !full {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "incremental schedules need cluster mode",
                ));
            }
            let id = self.backend.scheduled_backup(dest.as_ref())?;
            return Ok(format!("backup {id}"));
        }
        let previous_id = if full {
            None
        } else {
            list_any(dest.as_ref())?
                .backups
                .iter()
                .rev()
                .find(|m| m.kind() == rustegon_backup::cluster_manifest::CLUSTER_KIND)
                .map(|m| m.backup_id().to_owned())
        };
        let backup_id = BackupId::generate(self.clock.wall(), self.rng.as_ref())?;
        let request = ClusterBackupRequest {
            destination: r.destination.clone(),
            backup_id: backup_id.to_string(),
            scope: Scope {
                cluster: r.databases.is_empty(),
                databases: r.databases.clone(),
                collections: Vec::new(),
            },
            previous_id,
            single_file: true,
        };
        let job = rustegon_server::services::backup::BackupBackend::start_cluster_backup(
            self.backend.as_ref(),
            &request,
            &format!("schedule:{}", r.name),
            now,
            self.rng.as_ref(),
        )?;
        Ok(format!(
            "job {} backup {backup_id}",
            rustegon_jobs::hex(&job)
        ))
    }
}
