// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Change events (FR-CDC-002, data-model.md §9, PD-311).
//!
//! An event is derived from one committed version of a document key and the version it
//! replaced (`rustegon_mvcc::KeyChange`): no previous live version → `insert`; a tombstone →
//! `delete`; otherwise `update`, with an `updateDescription` computed as the top-level
//! difference of the two documents. The history does not tell a replace from an update, so
//! `replace` is not produced (an `update` whose description lists every changed field
//! describes it equally well); `invalidate`, `drop` and `rename` wait for DDL events, and
//! `txnId` / `txnSeq` / `txnSize` for the commit record to carry them (PD-311). `reason` is
//! `user` unless the source finds the TTL's delete-reason marker at the event's key and commit
//! timestamp (PD-337).

use rustegon_doc::{Document, Value};
use rustegon_mvcc::Timestamp;

use crate::position::Position;

/// Operation of a change event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    /// The document did not exist before.
    Insert,
    /// The document existed before and after.
    Update,
    /// The document existed before and not after.
    Delete,
}

impl Op {
    /// The `op` text of data-model.md §9.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "insert",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }

    /// Parses [`Op::as_str`] output.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "insert" => Some(Self::Insert),
            "update" => Some(Self::Update),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// Why a change happened (`reason` of data-model.md §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Reason {
    /// A client's write.
    #[default]
    User,
    /// A delete of an expired document by the TTL (data-model.md §8, TC-TTL-008).
    Ttl,
}

impl Reason {
    /// The `reason` text of data-model.md §9.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Ttl => "ttl",
        }
    }
}

/// What an `update` changed at the top level of the document.
#[derive(Debug, Clone, PartialEq)]
pub struct UpdateDescription {
    /// Fields added or changed, with their new values, in the new document's field order.
    pub updated: Document,
    /// Fields removed, in the old document's field order.
    pub removed: Vec<String>,
}

impl UpdateDescription {
    /// The top-level difference from `before` to `after`.
    #[must_use]
    pub fn diff(before: &Document, after: &Document) -> Self {
        let mut updated = Document::new();
        for (name, value) in after.iter() {
            if before.get(name) != Some(value) {
                updated.insert(name, value.clone());
            }
        }
        let removed = before
            .iter()
            .filter(|(name, _)| after.get(name).is_none())
            .map(|(name, _)| name.to_owned())
            .collect();
        Self { updated, removed }
    }
}

/// One change event (data-model.md §9).
#[derive(Debug, Clone, PartialEq)]
pub struct ChangeEvent {
    /// Operation.
    pub op: Op,
    /// Database name.
    pub db: String,
    /// Collection name.
    pub coll: String,
    /// The document's `_id`.
    pub id: Value,
    /// Commit timestamp of the transaction that wrote the version.
    pub commit_ts: Timestamp,
    /// `update` only.
    pub update: Option<UpdateDescription>,
    /// The document after the change (`insert`, `update`).
    pub full_document: Option<Document>,
    /// The document before the change (`update`, `delete`).
    pub before: Option<Document>,
    /// The engine key of the document (the stream position after this event).
    pub key: Vec<u8>,
    /// Why it happened ([`ChangeEvent::derive`] gives `user`; the source sets `ttl`).
    pub reason: Reason,
}

impl ChangeEvent {
    /// The event of a version change of a document: `after` / `before` are the documents
    /// (`None` = absent). `None` when the document is absent on both sides.
    #[must_use]
    pub fn derive(
        names: (&str, &str),
        key: Vec<u8>,
        commit_ts: Timestamp,
        before: Option<Document>,
        after: Option<Document>,
    ) -> Option<Self> {
        let op = match (&before, &after) {
            (None, None) => return None,
            (None, Some(_)) => Op::Insert,
            (Some(_), None) => Op::Delete,
            (Some(_), Some(_)) => Op::Update,
        };
        let id = after
            .as_ref()
            .or(before.as_ref())
            .and_then(|d| d.get("_id"))
            .cloned()
            .unwrap_or(Value::Null);
        let update = match (&before, &after) {
            (Some(b), Some(a)) => Some(UpdateDescription::diff(b, a)),
            _ => None,
        };
        Some(Self {
            op,
            db: names.0.to_owned(),
            coll: names.1.to_owned(),
            id,
            commit_ts,
            update,
            full_document: after,
            before,
            key,
            reason: Reason::User,
        })
    }

    /// The stream position right after this event.
    #[must_use]
    pub fn position(&self) -> Position {
        Position::event(self.commit_ts, self.key.clone())
    }

    /// The event as the document of data-model.md §9 (what filters see, and the JSON form),
    /// with the images the caller asks for.
    #[must_use]
    pub fn to_document(&self, full_document: bool, before: bool) -> Document {
        let mut d = Document::new();
        d.insert("op", Value::String(self.op.as_str().into()));
        let mut ns = Document::new();
        ns.insert("db", Value::String(self.db.clone()));
        ns.insert("coll", Value::String(self.coll.clone()));
        d.insert("ns", Value::Object(ns));
        let mut key = Document::new();
        key.insert("_id", self.id.clone());
        d.insert("key", Value::Object(key));
        d.insert("commitTs", Value::String(commit_ts_text(self.commit_ts)));
        if let Some(u) = &self.update {
            let mut ud = Document::new();
            ud.insert("updated", Value::Object(u.updated.clone()));
            ud.insert(
                "removed",
                Value::Array(u.removed.iter().cloned().map(Value::String).collect()),
            );
            ud.insert("truncatedArrays", Value::Array(Vec::new()));
            d.insert("updateDescription", Value::Object(ud));
        }
        if full_document && let Some(doc) = &self.full_document {
            d.insert("fullDocument", Value::Object(doc.clone()));
        }
        if before && let Some(doc) = &self.before {
            d.insert("fullDocumentBeforeChange", Value::Object(doc.clone()));
        }
        d.insert("reason", Value::String(self.reason.as_str().into()));
        d.insert("resumeToken", Value::String(self.position().to_text()));
        d
    }
}

/// A resolved event as the document of data-model.md §9.
#[must_use]
pub fn resolved_document(ts: Timestamp, position: &Position) -> Document {
    let mut d = Document::new();
    d.insert("op", Value::String("resolved".into()));
    d.insert("resolvedTs", Value::String(commit_ts_text(ts)));
    d.insert("resumeToken", Value::String(position.to_text()));
    d
}

/// `commitTs` text: `wall.logical` (data-model.md §9).
#[must_use]
pub fn commit_ts_text(ts: Timestamp) -> String {
    format!("{}.{}", ts.wall, ts.logical)
}

/// One item of a change stream.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamItem {
    /// A change.
    Change(ChangeEvent),
    /// No change at or below `ts` will follow on this stream.
    Resolved {
        /// The resolved timestamp.
        ts: Timestamp,
        /// The stream's position when it was emitted (its resume token): `(ts, ∞)` at the end
        /// of a window, the last event's position during a backlog.
        position: Position,
    },
}

impl StreamItem {
    /// The position right after this item.
    #[must_use]
    pub fn position(&self) -> Position {
        match self {
            Self::Change(e) => e.position(),
            Self::Resolved { position, .. } => position.clone(),
        }
    }
}
