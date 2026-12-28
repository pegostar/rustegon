// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cross-cluster replication, active-passive (ADR-049; FR-MDC-004, PD-771).
//!
//! **Write fence** (point 7): a database flagged as the target of a stream
//! (`XdcRole::Target`) refuses user writes to its documents until the stream's failover.
//! The check runs in every transaction before each write of a document-family key
//! ([`rustegon_txn::WriteFence`]), reading the database descriptor through the schema lease
//! cache, so the transaction's commit is bounded by the lease of what it read (ADR-046): a
//! write that passed before `CreateStream` flagged the database cannot commit after the flag's
//! drain. Index entries (other families) are not fenced, so index builds on the target run;
//! the applier's transactions bypass the fence (`Txn::bypass_write_fence`).

use rustegon_catalog::{
    CatalogRead, DatabaseDescriptor, Descriptor, XdcRole, decode_descriptor, keys::descriptor_key,
    set_database_options,
};
use rustegon_common::{Error, ErrorCode, Redacted};
use rustegon_doc::{
    Document, Value,
    keyspace::{DEFAULT_TENANT, Family, NS_USER},
    rdoc,
};
use rustegon_mvcc::Timestamp;
use rustegon_txn::{Txn, TxnError, WriteFence};

/// The fence of ADR-049 point 7 (module docs).
pub(super) struct XdcTargetFence;

/// Offset of the family byte in a user key: `0x03 tenant db_id(4) coll_id(4) family`.
const FAMILY_AT: usize = 10;

impl WriteFence for XdcTargetFence {
    fn check(&self, txn: &mut Txn, key: &[u8]) -> rustegon_txn::Result<()> {
        if key.len() <= FAMILY_AT
            || key[0] != NS_USER
            || key[1] != DEFAULT_TENANT
            || key[FAMILY_AT] != Family::Document as u8
        {
            return Ok(());
        }
        let db_id = u32::from_be_bytes([key[2], key[3], key[4], key[5]]);
        let Some(bytes) = txn.leased_get(&descriptor_key(db_id))? else {
            return Ok(());
        };
        // An undecodable descriptor fails the write elsewhere; the fence only refuses targets.
        let Ok(Descriptor::Database(d)) = decode_descriptor(&bytes) else {
            return Ok(());
        };
        match d.options.xdc {
            Some(XdcRole::Target { stream }) => Err(TxnError::Refused(Box::new(
                Error::new(
                    ErrorCode::PreconditionFailed,
                    format!(
                        "database {} is the target of XDC stream {stream}: it takes no writes \
                         before the stream's failover",
                        d.name
                    ),
                )
                .with_detail("reason", "xdc_target")
                .with_detail("stream", stream),
            ))),
            _ => Ok(()),
        }
    }
}

impl super::EmbeddedDb {
    /// How long this node, as a source, keeps a stream's history without a pull (point 6):
    /// [`XDC_MAX_RETENTION`] unless [`Self::set_xdc_max_retention`] changed it.
    #[must_use]
    pub fn xdc_max_retention(&self) -> std::time::Duration {
        std::time::Duration::from_nanos(
            self.xdc_retention_ns
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Sets the retention of [`Self::xdc_max_retention`] (`xdc.max_retention_secs`); it
    /// applies from the next pull, which extends a stream's hold by it.
    pub fn set_xdc_max_retention(&self, retention: std::time::Duration) {
        self.xdc_retention_ns.store(
            u64::try_from(retention.as_nanos()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Sets (or clears) the XDC role of database `name` (ADR-049 point 7), a descriptor change
    /// drained from every node's schema lease cache before it returns.
    ///
    /// # Errors
    /// `RGN-2009` (`reason = single_node`) for a target on a single node: the write fence runs
    /// in cluster mode only; `RGN-1030` for a missing database; transaction errors.
    pub fn set_database_xdc(
        &self,
        name: &str,
        xdc: Option<&XdcRole>,
    ) -> Result<DatabaseDescriptor, Error> {
        if matches!(xdc, Some(XdcRole::Target { .. })) && self.raft_store().is_none() {
            return Err(Error::new(
                ErrorCode::PreconditionFailed,
                "an XDC target needs cluster mode (ADR-049)",
            )
            .with_detail("reason", "single_node"));
        }
        self.run(|txn| {
            let db = req!(super::catalog(txn, |r| super::require_database(r, name))?);
            let mut options = db.options.clone();
            options.xdc = xdc.cloned();
            let altered = req!(super::catalog(txn, |r| set_database_options(
                r, &db, options
            ))?);
            super::apply(txn, &altered.mutations)?;
            Ok(Ok(altered.descriptor))
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Stream record v1 (ADR-049 point 10): the target's state of a stream, at `0x02 'x' ‖ name`.
// ---------------------------------------------------------------------------------------------

/// Format version of a stream record.
pub const XDC_FORMAT: i64 = 1;
/// `0x02 'x'`: every stream record starts with it.
pub const XDC_PREFIX: [u8; 2] = [0x02, b'x'];
/// The protected-timestamp owner kind of a stream's history hold on the source (point 6).
pub const XDC_OWNER_KIND: &str = "xdc_stream";
/// How long a source keeps a stream's history without a pull by default
/// (`xdc.max_retention_secs`, point 6; [`super::EmbeddedDb::set_xdc_max_retention`]).
pub const XDC_MAX_RETENTION: std::time::Duration = std::time::Duration::from_hours(24);

const TYPE_STREAM: &str = "xdc_stream";
const S_FORMAT: &str = "xdc_format";
const S_TYPE: &str = "type";
const S_NAME: &str = "name";
const S_ID: &str = "id";
const S_ADDRESSES: &str = "source_addresses";
const S_SERVER_NAME: &str = "source_server_name";
const S_CA: &str = "source_ca_pem";
const S_KEY: &str = "source_api_key";
const S_SOURCE_DB: &str = "source_database";
const S_TARGET_DB: &str = "target_database";
const S_STATE: &str = "state";
const S_FRONTIER_WALL: &str = "frontier_wall";
const S_FRONTIER_LOGICAL: &str = "frontier_logical";
const S_BOOT_WALL: &str = "bootstrap_wall";
const S_BOOT_LOGICAL: &str = "bootstrap_logical";
const S_BOOT_RESUME: &str = "bootstrap_resume";
const S_ERROR: &str = "error";
const STREAM_FIELDS: [&str; 17] = [
    S_FORMAT,
    S_TYPE,
    S_NAME,
    S_ID,
    S_ADDRESSES,
    S_SERVER_NAME,
    S_CA,
    S_KEY,
    S_SOURCE_DB,
    S_TARGET_DB,
    S_STATE,
    S_FRONTIER_WALL,
    S_FRONTIER_LOGICAL,
    S_BOOT_WALL,
    S_BOOT_LOGICAL,
    S_BOOT_RESUME,
    S_ERROR,
];

/// A stream's state (ADR-049 point 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    /// The first copy runs; no consistent cut yet.
    Bootstrapping,
    /// Following the source.
    Running,
    /// Stopped by an error.
    Failed,
    /// Failed over: the target is writable.
    FailedOver,
}

const STATES: [(StreamState, &str); 4] = [
    (StreamState::Bootstrapping, "bootstrapping"),
    (StreamState::Running, "running"),
    (StreamState::Failed, "failed"),
    (StreamState::FailedOver, "failed_over"),
];

/// A stream as the target stores it (ADR-049 point 10). The source API key is [`Redacted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRecord {
    /// Name (the key suffix).
    pub name: String,
    /// Stream id (32 hex digits), the source's handle of it.
    pub id: String,
    /// Source gRPC addresses.
    pub source_addresses: Vec<String>,
    /// TLS server name of the source.
    pub source_server_name: String,
    /// PEM of the source's CA(s).
    pub source_ca_pem: String,
    /// The API key the job authenticates with.
    pub source_api_key: Redacted<String>,
    /// Source database.
    pub source_database: String,
    /// Target database.
    pub target_database: String,
    /// State.
    pub state: StreamState,
    /// The source timestamp the target is at (`None` while bootstrapping).
    pub frontier: Option<Timestamp>,
    /// A bootstrap in progress: its snapshot timestamp and where its next page starts.
    pub bootstrap: Option<(Timestamp, Vec<u8>)>,
    /// What stopped the stream (`Failed`).
    pub error: Option<String>,
}

/// The system key of stream `name`.
#[must_use]
pub fn stream_key(name: &str) -> Vec<u8> {
    let mut k = XDC_PREFIX.to_vec();
    k.extend(name.as_bytes());
    k
}

fn stream_corrupt(what: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::StorageCorruption,
        format!("XDC stream record: {what}"),
    )
}

fn ts_ints(ts: Timestamp) -> Result<(Value, Value), Error> {
    let wall = i64::try_from(ts.wall).map_err(|_| stream_corrupt("wall time past 2262"))?;
    Ok((Value::Int64(wall), Value::Int64(i64::from(ts.logical))))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

impl StreamRecord {
    /// Whether this stored record is the stream `before` was read from and has not moved: the
    /// same stream (id), still running or bootstrapping, at the same frontier and bootstrap
    /// position. What a step, or the end of a stream on an error, checks in its transaction
    /// before it writes (PD-774).
    #[must_use]
    pub fn at_position_of(&self, before: &Self) -> bool {
        self.id == before.id
            && matches!(
                self.state,
                StreamState::Running | StreamState::Bootstrapping
            )
            && self.frontier == before.frontier
            && self.bootstrap == before.bootstrap
    }

    /// Encodes record v1 (`RDoc`).
    ///
    /// # Errors
    /// A wall time past 2262; `RDoc` encoding errors.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut d = Document::new();
        let text = |v: &str| Value::String(v.to_owned());
        d.insert(S_FORMAT, Value::Int64(XDC_FORMAT));
        d.insert(S_TYPE, text(TYPE_STREAM));
        d.insert(S_NAME, text(&self.name));
        d.insert(S_ID, text(&self.id));
        d.insert(
            S_ADDRESSES,
            Value::Array(self.source_addresses.iter().map(|a| text(a)).collect()),
        );
        d.insert(S_SERVER_NAME, text(&self.source_server_name));
        d.insert(S_CA, text(&self.source_ca_pem));
        d.insert(S_KEY, text(self.source_api_key.expose()));
        d.insert(S_SOURCE_DB, text(&self.source_database));
        d.insert(S_TARGET_DB, text(&self.target_database));
        let state = STATES
            .iter()
            .find(|(s, _)| *s == self.state)
            .map_or("", |(_, n)| n);
        d.insert(S_STATE, text(state));
        if let Some(f) = self.frontier {
            let (w, l) = ts_ints(f)?;
            d.insert(S_FRONTIER_WALL, w);
            d.insert(S_FRONTIER_LOGICAL, l);
        }
        if let Some((t, resume)) = &self.bootstrap {
            let (w, l) = ts_ints(*t)?;
            d.insert(S_BOOT_WALL, w);
            d.insert(S_BOOT_LOGICAL, l);
            d.insert(S_BOOT_RESUME, text(&hex(resume)));
        }
        if let Some(e) = &self.error {
            d.insert(S_ERROR, text(e));
        }
        rdoc::encode(&d).map_err(|e| stream_corrupt(e.to_string()))
    }

    /// Decodes record v1.
    ///
    /// # Errors
    /// `StorageCorruption` for anything but a well-formed v1 record (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let d = rdoc::decode(bytes).map_err(|e| stream_corrupt(e.to_string()))?;
        if let Some((name, _)) = d.iter().find(|(n, _)| !STREAM_FIELDS.contains(n)) {
            return Err(stream_corrupt(format!("unknown field {name:?}")));
        }
        let text = |n: &str| match d.get(n) {
            Some(Value::String(s)) => Ok(s.clone()),
            _ => Err(stream_corrupt(format!("{n} missing or not a string"))),
        };
        let int = |n: &str| match d.get(n) {
            None => Ok(None),
            Some(Value::Int64(v)) => Ok(Some(*v)),
            _ => Err(stream_corrupt(format!("{n} not an integer"))),
        };
        let ts = |w: &str, l: &str| -> Result<Option<Timestamp>, Error> {
            match (int(w)?, int(l)?) {
                (None, None) => Ok(None),
                (Some(w), Some(l)) => Ok(Some(Timestamp::new(
                    u64::try_from(w).map_err(|_| stream_corrupt("negative wall time"))?,
                    u32::try_from(l).map_err(|_| stream_corrupt("bad logical time"))?,
                ))),
                _ => Err(stream_corrupt("half a timestamp")),
            }
        };
        if int(S_FORMAT)? != Some(XDC_FORMAT) {
            return Err(stream_corrupt("unsupported xdc_format"));
        }
        if text(S_TYPE)? != TYPE_STREAM {
            return Err(stream_corrupt("type is not \"xdc_stream\""));
        }
        let addresses = match d.get(S_ADDRESSES) {
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| match v {
                    Value::String(s) => Ok(s.clone()),
                    _ => Err(stream_corrupt("an address is not a string")),
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(stream_corrupt("source_addresses missing")),
        };
        let state_text = text(S_STATE)?;
        let state = STATES
            .iter()
            .find(|(_, n)| *n == state_text)
            .map(|(s, _)| *s)
            .ok_or_else(|| stream_corrupt(format!("unknown state {state_text:?}")))?;
        let bootstrap = match ts(S_BOOT_WALL, S_BOOT_LOGICAL)? {
            None if d.get(S_BOOT_RESUME).is_none() => None,
            Some(t) => Some((
                t,
                unhex(&text(S_BOOT_RESUME)?).ok_or_else(|| stream_corrupt("bad resume key"))?,
            )),
            None => return Err(stream_corrupt("a resume key without its timestamp")),
        };
        let error = match d.get(S_ERROR) {
            None => None,
            Some(_) => Some(text(S_ERROR)?),
        };
        Ok(Self {
            name: text(S_NAME)?,
            id: text(S_ID)?,
            source_addresses: addresses,
            source_server_name: text(S_SERVER_NAME)?,
            source_ca_pem: text(S_CA)?,
            source_api_key: Redacted::new(text(S_KEY)?),
            source_database: text(S_SOURCE_DB)?,
            target_database: text(S_TARGET_DB)?,
            state,
            frontier: ts(S_FRONTIER_WALL, S_FRONTIER_LOGICAL)?,
            bootstrap,
            error,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Source side (ADR-049 points 2, 5, 6).
// ---------------------------------------------------------------------------------------------

/// A collection of the source database (ADR-049 point 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceCollection {
    /// Collection id on the source.
    pub id: u32,
    /// Name.
    pub name: String,
    /// Hashed shard key.
    pub hashed: bool,
}

/// One page of a step (ADR-049 point 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledPage {
    /// The step's end `R`.
    pub to: Timestamp,
    /// The database's collections.
    pub collections: Vec<SourceCollection>,
    /// Changed keys with their value at `R` (`None`: deleted).
    pub changes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// Where the next page starts; `None`: the step is complete.
    pub resume: Option<Vec<u8>>,
}

/// The data span of database `id`: `0x03 tenant db_id`.
fn database_span(id: u32) -> (Vec<u8>, Vec<u8>) {
    let mut start = vec![NS_USER, DEFAULT_TENANT];
    start.extend(id.to_be_bytes());
    let mut end = vec![NS_USER, DEFAULT_TENANT];
    end.extend(id.saturating_add(1).to_be_bytes());
    (start, end)
}

impl super::EmbeddedDb {
    /// The source side of a step (ADR-049 points 2, 5, 6): up to `max` keys of database
    /// `database`'s span, from `resume` (or its start), changed in `(from, to]`, or every key
    /// at `to` when `from` is `None` (a bootstrap). `to` `None` starts a step: the source
    /// picks its smallest applied closed timestamp, moves the stream's history hold up to
    /// `from` (or creates it at `to` for a bootstrap) and extends it by the retention.
    /// The first pull of a stream flags the database as an XDC source.
    ///
    /// # Errors
    /// `RGN-2009` (`reason = xdc_target`) on a target database; `RGN-1030` for a missing
    /// database; `RGN-2007` when the hold is gone (the target was away longer than the
    /// retention) or cannot be moved; export errors.
    // One step's two cases (bootstrap, changes) read top to bottom.
    #[allow(clippy::too_many_lines)]
    pub fn xdc_pull(
        self: &std::sync::Arc<Self>,
        stream_id: &str,
        database: &str,
        from: Option<Timestamp>,
        to: Option<Timestamp>,
        resume: Option<&[u8]>,
        max: usize,
    ) -> Result<PulledPage, Error> {
        let db = self.database(database)?.ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!("database {database} not found"),
            )
        })?;
        match &db.options.xdc {
            Some(XdcRole::Target { stream }) => {
                return Err(Error::new(
                    ErrorCode::PreconditionFailed,
                    format!("database {database} is the target of XDC stream {stream}"),
                )
                .with_detail("reason", "xdc_target"));
            }
            Some(XdcRole::Source) => {}
            None => {
                self.set_database_xdc(database, Some(&XdcRole::Source))?;
            }
        }
        let owner = format!("{database}/{stream_id}");
        let retention = self.xdc_max_retention();
        let held: Vec<_> = self
            .protection_records()?
            .into_iter()
            .filter(|r| r.owner_kind == XDC_OWNER_KIND && r.owner_id == owner)
            .collect();
        let (start, end) = database_span(db.id);
        let next = resume.map_or(start, <[u8]>::to_vec);
        let collections = self
            .list_collections(database)?
            .into_iter()
            .map(|c| SourceCollection {
                id: c.id,
                name: c.name,
                hashed: c.shard_key.strategy == rustegon_catalog::ShardStrategy::Hashed,
            })
            .collect();
        let gone = || {
            Error::new(
                ErrorCode::ReadTimestampTooOld,
                "the source no longer holds this stream's history (retention exceeded); \
                 re-create the stream",
            )
        };
        let Some(from) = from else {
            // Bootstrap: the hold is the snapshot's own record.
            let snapshot = match to {
                None => {
                    // The stream's other holds stay (PD-774): a runner that lost its job lease
                    // may still be reading at one of them, and whichever commits a first page
                    // is resumed at its own. The first change step that moves the hold releases
                    // those below it; `xdc_release_source` and the expiry take the rest.
                    let s = self.pin_cluster_snapshot(XDC_OWNER_KIND, &owner, retention)?;
                    s.keep_protection();
                    s
                }
                Some(t) => {
                    let record = held.iter().find(|r| r.ts == t).ok_or_else(gone)?;
                    let s = self.adopt_cluster_snapshot(&record.id, retention)?;
                    s.keep_protection();
                    s
                }
            };
            let rows = self.export_rows(&snapshot, &next, &end, max)?;
            let resume = (rows.len() >= max)
                .then(|| {
                    rows.last()
                        .map(|(k, _)| rustegon_mvcc::key::next_logical_key(k))
                })
                .flatten();
            return Ok(PulledPage {
                to: snapshot.ts(),
                collections,
                changes: rows
                    .into_iter()
                    .map(|(k, v)| (k, Some(v.to_vec())))
                    .collect(),
                resume,
            });
        };
        // A hold at or below `from`, unexpired: the deletes since `from` are still there.
        let Some(floor) = held.iter().filter(|r| r.ts <= from).max_by_key(|r| r.ts) else {
            return Err(gone());
        };
        let mut hold_id = floor.id;
        let to = if let Some(t) = to {
            t
        } else {
            // A new step: move the hold up to `from` when it is behind (best effort: an old
            // `from` cannot be protected anew, the old hold then stays), then extend.
            if floor.ts < from
                && let Ok(moved) = self.protect_timestamp(from, XDC_OWNER_KIND, &owner, retention)
            {
                for old in held.iter().filter(|r| r.ts < from) {
                    self.release_protection(&old.id)?;
                }
                hold_id = moved.id;
            }
            self.consistent_timestamp()?.max(from)
        };
        let snapshot = self.snapshot_above_hold(&hold_id, to, retention)?;
        if to == from {
            return Ok(PulledPage {
                to,
                collections,
                changes: Vec::new(),
                resume: None,
            });
        }
        let (rows, resume) = self.export_changes(&snapshot, &next, &end, from, max)?;
        Ok(PulledPage {
            to,
            collections,
            changes: rows
                .into_iter()
                .map(|(k, v)| (k, v.map(|v| v.to_vec())))
                .collect(),
            resume,
        })
    }

    /// Releases every history hold of stream `stream_id` on `database`, and the database's
    /// source flag when no other stream holds it (ADR-049 point 6); `false` if there was none.
    ///
    /// # Errors
    /// Transaction errors.
    pub fn xdc_release_source(&self, stream_id: &str, database: &str) -> Result<bool, Error> {
        let owner = format!("{database}/{stream_id}");
        let prefix = format!("{database}/");
        let records = self.protection_records()?;
        let mut released = false;
        for r in records
            .iter()
            .filter(|r| r.owner_kind == XDC_OWNER_KIND && r.owner_id == owner)
        {
            released |= self.release_protection(&r.id)?;
        }
        let others = records.iter().any(|r| {
            r.owner_kind == XDC_OWNER_KIND && r.owner_id.starts_with(&prefix) && r.owner_id != owner
        });
        if !others
            && let Some(db) = self.database(database)?
            && db.options.xdc == Some(XdcRole::Source)
        {
            self.set_database_xdc(database, None)?;
        }
        Ok(released)
    }

    // -----------------------------------------------------------------------------------------
    // Target side (ADR-049 points 2, 4, 5, 9, 10).
    // -----------------------------------------------------------------------------------------

    /// Every stream record of this (target) cluster, by name.
    ///
    /// # Errors
    /// Transaction errors; a corrupt record.
    pub fn xdc_streams(&self) -> Result<Vec<StreamRecord>, Error> {
        let rows = self.serializable_system_transaction(|t| t.scan_prefix(&XDC_PREFIX))?;
        rows.iter().map(|(_, v)| StreamRecord::decode(v)).collect()
    }

    /// Stream `name`, if any.
    ///
    /// # Errors
    /// As [`Self::xdc_streams`].
    pub fn xdc_stream(&self, name: &str) -> Result<Option<StreamRecord>, Error> {
        let key = stream_key(name);
        self.serializable_system_transaction(|t| {
            t.get(&key)?.map(|v| StreamRecord::decode(&v)).transpose()
        })
    }

    /// Creates stream `record` (ADR-049 point 7): the target database is created if missing
    /// and must hold no document; it is flagged as the stream's target (drained from every
    /// node before this returns).
    ///
    /// # Errors
    /// `RGN-1031` for a taken name; `RGN-2009` when the target database holds documents or
    /// takes part in another stream, or on a single node; transaction errors.
    pub fn xdc_create_stream(&self, record: &StreamRecord) -> Result<(), Error> {
        if self.raft_store().is_none() {
            return Err(Error::new(
                ErrorCode::PreconditionFailed,
                "XDC streams need cluster mode (ADR-049)",
            )
            .with_detail("reason", "single_node"));
        }
        let refused = |why: String| {
            Err(Error::new(ErrorCode::PreconditionFailed, why).with_detail("reason", "xdc_target"))
        };
        let db = match self.database(&record.target_database)? {
            Some(db) => db,
            None => match self.create_database(
                &record.target_database,
                &rustegon_catalog::DatabaseOptions::default(),
            ) {
                Ok(db) => db,
                Err(e) if e.code() == ErrorCode::AlreadyExists => self
                    .database(&record.target_database)?
                    .ok_or_else(|| Error::new(ErrorCode::Internal, "database vanished"))?,
                Err(e) => return Err(e),
            },
        };
        if db.options.xdc.is_some() {
            return refused(format!(
                "database {} already takes part in an XDC stream",
                record.target_database
            ));
        }
        let (start, end) = database_span(db.id);
        let any = self.run(|txn| Ok(Ok(txn.scan(&start, &end, 1)?)))?;
        if !any.is_empty() {
            return refused(format!(
                "database {} is not empty: a stream needs an empty target",
                record.target_database
            ));
        }
        let key = stream_key(&record.name);
        let value = record.encode()?;
        self.serializable_system_transaction(|t| {
            if t.get(&key)?.is_some() {
                return Err(Error::new(
                    ErrorCode::AlreadyExists,
                    format!("XDC stream {} exists", record.name),
                ));
            }
            t.apply(vec![rustegon_catalog::Mutation::Put {
                key: key.clone(),
                value: value.clone(),
            }])
        })?;
        self.set_database_xdc(
            &record.target_database,
            Some(&XdcRole::Target {
                stream: record.name.clone(),
            }),
        )?;
        Ok(())
    }

    /// Marks the stream of `before` failed with `error`, if it is still where `before` read it
    /// (same frontier and bootstrap position, still running or bootstrapping); `false` when
    /// it moved on or stopped meanwhile: the error then came from a runner another one has
    /// overtaken, and says nothing about the stream (PD-774).
    ///
    /// # Errors
    /// Transaction errors; a corrupt record.
    pub fn xdc_fail_stream(&self, before: &StreamRecord, error: &str) -> Result<bool, Error> {
        let key = stream_key(&before.name);
        self.serializable_system_transaction(|t| {
            let Some(mut record) = t.get(&key)?.map(|v| StreamRecord::decode(&v)).transpose()?
            else {
                return Ok(false);
            };
            if !record.at_position_of(before) {
                return Ok(false);
            }
            record.state = StreamState::Failed;
            record.error = Some(error.to_owned());
            t.apply(vec![rustegon_catalog::Mutation::Put {
                key: key.clone(),
                value: record.encode()?,
            }])?;
            Ok(true)
        })
    }

    /// Applies one step (ADR-049 points 2, 4, 5): the source documents among `changes` are
    /// written to the target database by name (collections created on first use), and the
    /// stream record `after` (its new frontier or bootstrap position) is written, all in one
    /// transaction that bypasses the target fence. Keys that are not documents (counters, TTL
    /// reason keys) are skipped.
    ///
    /// The transaction commits only if the stored record is still where `before`, the record
    /// the step was pulled from, read it (PD-774): the job lease does not keep a second runner
    /// away for the whole of a step, and a step pulled from an older position would put the
    /// frontier back over documents a newer step wrote.
    ///
    /// # Errors
    /// `Cancelled` when the stream stopped, failed over or was dropped, or when another step
    /// moved it on; `RGN-5002` for an undecodable source key or document; write errors
    /// (`RGN-2004` when the step is too large for one transaction); transaction errors.
    pub fn xdc_apply_step(
        &self,
        collections: &[SourceCollection],
        changes: &[(Vec<u8>, Option<Vec<u8>>)],
        before: &StreamRecord,
        after: &StreamRecord,
    ) -> Result<(), Error> {
        use rustegon_doc::{
            keyenc::{Direction, decode_element},
            keyspace::{ShardHash, is_document_key},
        };

        let bad =
            |what: &str| Error::new(ErrorCode::StorageCorruption, format!("XDC step: {what}"));
        // Decoded once, outside the retried body.
        let mut docs = Vec::new();
        for (key, value) in changes {
            if key.len() <= FAMILY_AT || key[FAMILY_AT] != Family::Document as u8 {
                continue;
            }
            let coll_id = u32::from_be_bytes([key[6], key[7], key[8], key[9]]);
            let Some(coll) = collections.iter().find(|c| c.id == coll_id) else {
                // A collection dropped on the source after the export read it.
                continue;
            };
            let shard = if coll.hashed {
                ShardHash::Hashed
            } else {
                ShardHash::Unhashed
            };
            if !is_document_key(key, shard) {
                continue;
            }
            let offset = FAMILY_AT + 1 + if coll.hashed { 2 } else { 0 };
            let (id, _) = decode_element(&key[offset..], Direction::Ascending)
                .map_err(|e| bad(&e.to_string()))?;
            let id = id.ok_or_else(|| bad("a document key without an _id"))?;
            let doc = match value {
                None => None,
                Some(v) => {
                    let mut d = rdoc::decode(v).map_err(|e| bad(&e.to_string()))?;
                    // The target's write path sets its own server fields (point 4).
                    for f in ["_rev", "_createdAt", "_updatedAt"] {
                        d.remove(f);
                    }
                    Some(d)
                }
            };
            docs.push((coll.name.clone(), id, doc));
        }
        let (key, value) = (stream_key(&after.name), after.encode()?);
        let database = after.target_database.clone();
        self.run(|txn| {
            // The stored record in the same transaction: a failover or a drop that committed
            // first stops this step; one that commits later reads the frontier it wrote.
            let current = txn.get(&key)?.map(|v| StreamRecord::decode(&v));
            match current {
                Some(Ok(r)) if r.at_position_of(before) => {}
                Some(Ok(r))
                    if matches!(r.state, StreamState::Running | StreamState::Bootstrapping) =>
                {
                    return Ok(Err(Error::new(
                        ErrorCode::Cancelled,
                        format!("XDC stream {}: another step moved it on", after.name),
                    )));
                }
                Some(Err(e)) => return Ok(Err(e)),
                _ => {
                    return Ok(Err(Error::new(
                        ErrorCode::Cancelled,
                        format!(
                            "XDC stream {} was failed over, stopped or dropped",
                            after.name
                        ),
                    )));
                }
            }
            txn.bypass_write_fence();
            for (coll, id, doc) in &docs {
                let existing = match req!(super::existing_collection(txn, &database, coll)?) {
                    Some(c) => match super::read_doc(txn, &c, id)? {
                        Ok(found) => found.map(|old| (c, old)),
                        Err(e) => return Ok(Err(e)),
                    },
                    None => None,
                };
                match (doc, existing) {
                    (Some(d), Some((c, old))) => {
                        req!(self.replace_in(txn, &c, id, &old, d)?);
                    }
                    (Some(d), None) => {
                        req!(self.insert_in(txn, &database, coll, d, id)?);
                    }
                    (None, Some((c, old))) => {
                        req!(self.delete_in(txn, &c, id, &old)?);
                    }
                    (None, None) => {}
                }
            }
            txn.put(&key, value.clone())?;
            Ok(Ok(()))
        })
    }

    /// Fails stream `name` over (ADR-049 point 9): marks it failed over and clears the target
    /// flag; returns the cut (its frontier).
    ///
    /// # Errors
    /// `RGN-1030` for an unknown stream; `RGN-2009` while it bootstraps (no consistent cut)
    /// or when it failed over already; transaction errors.
    pub fn xdc_failover(&self, name: &str) -> Result<Timestamp, Error> {
        let key = stream_key(name);
        // Read and marked in one serializable transaction, which a concurrent step also reads
        // and writes: the cut is the frontier of the last step that committed.
        let record = self.serializable_system_transaction(|t| {
            let mut record = t
                .get(&key)?
                .map(|v| StreamRecord::decode(&v))
                .transpose()?
                .ok_or_else(|| {
                    Error::new(ErrorCode::NotFound, format!("XDC stream {name} not found"))
                })?;
            match (record.state, record.frontier) {
                (StreamState::FailedOver, _) => {
                    return Err(Error::new(
                        ErrorCode::PreconditionFailed,
                        format!("XDC stream {name} failed over already"),
                    ));
                }
                (_, None) => {
                    return Err(Error::new(
                        ErrorCode::PreconditionFailed,
                        format!("XDC stream {name} is still bootstrapping: no consistent cut yet"),
                    )
                    .with_detail("reason", "bootstrapping"));
                }
                (_, Some(_)) => {}
            }
            record.state = StreamState::FailedOver;
            record.bootstrap = None;
            t.apply(vec![rustegon_catalog::Mutation::Put {
                key: key.clone(),
                value: record.encode()?,
            }])?;
            Ok(record)
        })?;
        self.set_database_xdc(&record.target_database, None)?;
        record
            .frontier
            .ok_or_else(|| Error::new(ErrorCode::Internal, "a failed-over stream without a cut"))
    }

    /// Forgets stream `name`; its target database keeps its documents and its flag unless the
    /// stream failed over. `false` when there was none.
    ///
    /// # Errors
    /// Transaction errors.
    pub fn xdc_drop_stream(&self, name: &str) -> Result<bool, Error> {
        let key = stream_key(name);
        self.serializable_system_transaction(|t| {
            let found = t.get(&key)?.is_some();
            if found {
                t.apply(vec![rustegon_catalog::Mutation::Delete {
                    key: key.clone(),
                }])?;
            }
            Ok(found)
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;

    use rustegon_catalog::DatabaseOptions;
    use rustegon_sim_api::{FileSystem, OsRng, StdFileSystem, SystemClock};

    use super::*;
    use crate::EmbeddedDb;

    /// ADR-049 points 1 and 7: a single node has no write fence, so it refuses to make a
    /// database an XDC target (`RGN-2009 reason = single_node`); a source is a flag only.
    #[test]
    fn adr_049_a_single_node_refuses_a_target() {
        let dir = tempfile::tempdir().unwrap();
        let fs: Arc<dyn FileSystem> = Arc::new(StdFileSystem);
        let db = EmbeddedDb::open(
            fs,
            dir.path(),
            Arc::new(SystemClock::new()),
            Arc::new(OsRng),
        )
        .unwrap();
        db.create_database("dr", &DatabaseOptions::default())
            .unwrap();
        let target = XdcRole::Target {
            stream: "s1".into(),
        };
        let e = db.set_database_xdc("dr", Some(&target)).unwrap_err();
        assert_eq!(e.code(), ErrorCode::PreconditionFailed, "{e}");
        let d = db.set_database_xdc("dr", Some(&XdcRole::Source)).unwrap();
        assert_eq!(d.options.xdc, Some(XdcRole::Source));
    }
}
