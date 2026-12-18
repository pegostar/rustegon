// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon backup cluster-create | cluster-restore | job`: cluster backups and restores
//! through the node (M13b; PD-757, PD-758, PD-761; backup-restore.md "Cluster backup format v2
//! and cluster restore"). Both start a durable job that any node of the cluster may finish;
//! the command prints the job id and, with `--wait`, follows the job to its end (exit status 1
//! when it fails or is cancelled). `backup list|get|verify` show cluster backups too.

use std::{collections::BTreeMap, fmt::Write as _, time::Duration};

use rustegon_proto::v1::{
    GetBackupJobRequest, GetBackupJobResponse, GetBackupRequest, StartClusterBackupRequest,
    StartClusterRestoreRequest, backup_service_client::BackupServiceClient,
};
use rustegon_sim_api::SystemClock;

use crate::{
    client::Client,
    output::{CliError, CliResult, fail, out},
};

/// How often `--wait` reads the job.
const POLL: Duration = Duration::from_secs(1);

/// The scope and options of `backup cluster-create`.
#[derive(Debug, Default)]
pub struct ClusterCreate {
    pub to: String,
    pub databases: Vec<String>,
    pub collections: Vec<String>,
    pub incremental_from: Option<String>,
    pub directory: bool,
    pub wait: bool,
}

/// The scope and options of `backup cluster-restore`.
#[derive(Debug, Default)]
pub struct ClusterRestore {
    pub from: String,
    pub id: String,
    pub databases: Vec<String>,
    pub collections: Vec<String>,
    pub rename: Vec<String>,
    pub into_database: Option<String>,
    pub wait: bool,
}

/// One line describing a job.
pub fn job_line(j: &GetBackupJobResponse) -> String {
    let mut line = format!(
        "job={}\tkind={}\tstate={}\tprogress={}.{:02}%",
        j.job_id,
        j.kind,
        j.state,
        j.progress / 100,
        j.progress % 100
    );
    if !j.backup_id.is_empty() {
        let _ = write!(line, "\tbackup={}", j.backup_id);
    }
    if !j.error.is_empty() {
        let _ = write!(line, "\terror={}", j.error);
    }
    line
}

/// `OLD=NEW` pairs of `--as`.
fn parse_renames(pairs: &[String]) -> CliResult<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for pair in pairs {
        match pair.split_once('=') {
            Some((old, new)) if !old.is_empty() && !new.is_empty() => {
                if out.insert(old.to_owned(), new.to_owned()).is_some() {
                    return fail(format!("--as {old}=…: given twice"));
                }
            }
            _ => return fail(format!("--as {pair:?}: expected OLD=NEW")),
        }
    }
    Ok(out)
}

/// The one source database `--into-database` renames: the databases named by `--database` and
/// `--collection`, else every database of the backup (`backup_databases`, read only then).
fn into_database_source(
    databases: &[String],
    collections: &[String],
    backup_databases: impl FnOnce() -> CliResult<Vec<String>>,
) -> CliResult<String> {
    let mut names: Vec<String> = databases.to_vec();
    for c in collections {
        match c.split_once('.') {
            Some((db, coll)) if !db.is_empty() && !coll.is_empty() => names.push(db.to_owned()),
            _ => return fail(format!("--collection {c:?}: expected DB.COLLECTION")),
        }
    }
    if names.is_empty() {
        names = backup_databases()?;
    }
    names.sort();
    names.dedup();
    match names.as_slice() {
        [one] => Ok(one.clone()),
        [] => fail("--into-database: the backup holds no database"),
        _ => fail(format!(
            "--into-database needs a scope of one database, not {}; choose one with --database \
             or rename each with --as OLD=NEW",
            names.join(", ")
        )),
    }
}

/// The `StartClusterRestore` request of `r`; `backup_databases` is read only for
/// `--into-database` without a scope.
fn restore_request(
    r: &ClusterRestore,
    backup_databases: impl FnOnce() -> CliResult<Vec<String>>,
) -> CliResult<StartClusterRestoreRequest> {
    let mut rename = parse_renames(&r.rename)?;
    if let Some(target) = &r.into_database {
        let source = into_database_source(&r.databases, &r.collections, backup_databases)?;
        rename.insert(source, target.clone());
    }
    Ok(StartClusterRestoreRequest {
        destination: r.from.clone(),
        backup_id: r.id.clone(),
        databases: r.databases.clone(),
        collections: r.collections.clone(),
        rename: rename.into_iter().collect(),
    })
}

/// Reads the job until it ends; a failed or cancelled job is an error.
fn follow(client: &Client, job_id: &str) -> CliResult<()> {
    let mut svc = BackupServiceClient::new(client.channel());
    loop {
        let job = client
            .call(svc.get_backup_job(client.request(GetBackupJobRequest {
                job_id: job_id.to_owned(),
            })))?
            .into_inner();
        match job.state.as_str() {
            "pending" | "running" => client.sleep(&SystemClock::new(), POLL),
            "succeeded" => return out(&job_line(&job)),
            _ => return Err(CliError(job_line(&job))),
        }
    }
}

/// `backup cluster-create`.
pub fn create(client: &Client, c: ClusterCreate) -> CliResult<()> {
    let mut svc = BackupServiceClient::new(client.channel());
    let r = client
        .call(
            svc.start_cluster_backup(client.request(StartClusterBackupRequest {
                destination: c.to,
                databases: c.databases,
                collections: c.collections,
                incremental_from: c.incremental_from.unwrap_or_default(),
                directory: c.directory,
            })),
        )?
        .into_inner();
    out(&format!("started job={}\tbackup={}", r.job_id, r.backup_id))?;
    if c.wait {
        follow(client, &r.job_id)
    } else {
        Ok(())
    }
}

/// `backup cluster-restore`.
pub fn restore(client: &Client, r: &ClusterRestore) -> CliResult<()> {
    let mut svc = BackupServiceClient::new(client.channel());
    let request = restore_request(r, || {
        let got = client
            .call(svc.get_backup(client.request(GetBackupRequest {
                destination: r.from.clone(),
                backup_id: r.id.clone(),
            })))?
            .into_inner();
        Ok(got.backup.map(|b| b.databases).unwrap_or_default())
    })?;
    let started = client
        .call(svc.start_cluster_restore(client.request(request)))?
        .into_inner();
    out(&format!("started job={}", started.job_id))?;
    if r.wait {
        follow(client, &started.job_id)
    } else {
        Ok(())
    }
}

/// `backup job`.
pub fn job(client: &Client, id: &str, wait: bool) -> CliResult<()> {
    if wait {
        return follow(client, id);
    }
    let mut svc = BackupServiceClient::new(client.channel());
    let job = client
        .call(svc.get_backup_job(client.request(GetBackupJobRequest {
            job_id: id.to_owned(),
        })))?
        .into_inner();
    out(&job_line(&job))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none() -> CliResult<Vec<String>> {
        panic!("the backup is not read when the scope names the database")
    }

    #[test]
    fn pd_761_into_database_renames_the_one_database_of_the_scope() {
        let r = ClusterRestore {
            from: "/b".into(),
            id: "x".into(),
            collections: vec!["shop.items".into(), "shop.logs".into()],
            into_database: Some("shop2".into()),
            ..ClusterRestore::default()
        };
        let req = restore_request(&r, none).unwrap();
        assert_eq!(req.rename, [("shop".to_owned(), "shop2".to_owned())].into());
        assert_eq!(req.collections, r.collections);

        // Without a scope the backup's databases decide.
        let r = ClusterRestore {
            into_database: Some("t".into()),
            ..ClusterRestore::default()
        };
        let req = restore_request(&r, || Ok(vec!["only".into()])).unwrap();
        assert_eq!(req.rename, [("only".to_owned(), "t".to_owned())].into());
        let err = restore_request(&r, || Ok(vec!["a".into(), "b".into()])).unwrap_err();
        assert!(err.0.contains("one database"), "{}", err.0);
    }

    #[test]
    fn pd_761_renames_are_old_equals_new_once_each() {
        assert_eq!(
            parse_renames(&["a=b".into(), "c=d".into()]).unwrap(),
            [("a".into(), "b".into()), ("c".into(), "d".into())].into()
        );
        for bad in [&["a"][..], &["=b"], &["a="], &["a=b", "a=c"]] {
            let bad: Vec<String> = bad.iter().map(|s| (*s).to_owned()).collect();
            assert!(parse_renames(&bad).is_err(), "{bad:?}");
        }
        let bad = ClusterRestore {
            collections: vec!["nodot".into()],
            into_database: Some("t".into()),
            ..ClusterRestore::default()
        };
        assert!(restore_request(&bad, none).is_err());
    }

    #[test]
    fn pd_761_job_line_shows_progress_and_error() {
        let j = GetBackupJobResponse {
            job_id: "ab".into(),
            kind: "cluster_backup".into(),
            state: "failed".into(),
            progress: 1234,
            error: "RGN-2007".into(),
            backup_id: "id".into(),
        };
        assert_eq!(
            job_line(&j),
            "job=ab\tkind=cluster_backup\tstate=failed\tprogress=12.34%\tbackup=id\terror=RGN-2007"
        );
    }
}
