// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Descriptor persistence: catalog format v1 (and v2, below) = a canonical `RDoc` (data-model.md §4) with fixed
//! fields (database-engine.md §2.5).
//!
//! ```text
//! database   { catalog_format: 1, type: "database", id, name, version, state,
//!              options: { implicitCollectionCreation: bool } }
//! collection { catalog_format: 1, type: "collection", id, database_id, name, kind, version,
//!              state, shard_key: { strategy, fields: [string] },
//!              options: { validator?: string, validationLevel, validationAction } }
//! ```
//! Catalog format 2 (FR-TTL-001, FR-REV-001; PD-281) adds two optional objects to the options of
//! a collection. A descriptor is written as format 2 only when it carries one of them, so every
//! descriptor without them keeps its format-1 bytes; format 1 is still read:
//! ```text
//! options: { …, ttl?: { expireAfterSeconds?: int64, resetOnUpdate: bool },
//!               revisions?: { maxRevisions: int64, maxAgeSeconds?: int64, purgeOnDelete: bool } }
//! ```
//! Catalog format 3 (FR-MDC-002; PD-770) adds an optional string to the options of a database,
//! written only when it is not `"zone"`, so every database descriptor without it keeps its
//! format-1 bytes; collections stay at formats 1 and 2:
//! ```text
//! options: { implicitCollectionCreation: bool, survivalGoal?: "zone"|"region",
//!            xdcRole?: "source"|"target", xdcStream?: string }
//! ```
//! `xdcStream` is present exactly when `xdcRole` is `"target"` (ADR-049 point 7); a format-3
//! descriptor carries a survival goal other than `"zone"` or an XDC role.
//! Integers are `int64`; ids must fit in u32 and versions are ≥ 1. Decoding is strict: unknown
//! fields, wrong types and unknown enum strings are corruption, because a new field or value
//! means a new `catalog_format` (implementation-rules.md §6) and silently dropping it on a
//! rewrite would lose metadata.

use rustegon_doc::{Document, Value, rdoc};

use crate::{
    descriptor::{
        CollectionDescriptor, CollectionKind, CollectionOptions, DatabaseDescriptor,
        DatabaseOptions, Descriptor, DescriptorState, RevisionOptions, ShardKey, ShardStrategy,
        SurvivalGoal, TtlOptions, ValidationAction, ValidationLevel, XdcRole,
    },
    error::{CatalogError, CatalogResult},
};

/// Newest catalog format written by this crate (the `catalog_format` field; module docs).
pub const CATALOG_FORMAT: i64 = 3;
/// The format of every descriptor without TTL or revision options or a survival goal.
const CATALOG_FORMAT_V1: i64 = 1;
/// A collection with TTL or revision options.
const CATALOG_FORMAT_V2: i64 = 2;

const F_FORMAT: &str = "catalog_format";
const F_TYPE: &str = "type";
const F_ID: &str = "id";
const F_DATABASE_ID: &str = "database_id";
const F_NAME: &str = "name";
const F_KIND: &str = "kind";
const F_VERSION: &str = "version";
const F_STATE: &str = "state";
const F_SHARD_KEY: &str = "shard_key";
const F_STRATEGY: &str = "strategy";
const F_FIELDS: &str = "fields";
const F_OPTIONS: &str = "options";
const F_IMPLICIT: &str = "implicitCollectionCreation";
const F_SURVIVAL: &str = "survivalGoal";
const F_XDC_ROLE: &str = "xdcRole";
const F_XDC_STREAM: &str = "xdcStream";
const F_VALIDATOR: &str = "validator";
const F_LEVEL: &str = "validationLevel";
const F_ACTION: &str = "validationAction";
const F_TTL: &str = "ttl";
const F_EXPIRE_AFTER: &str = "expireAfterSeconds";
const F_RESET_ON_UPDATE: &str = "resetOnUpdate";
const F_REVISIONS: &str = "revisions";
const F_MAX_REVISIONS: &str = "maxRevisions";
const F_MAX_AGE: &str = "maxAgeSeconds";
const F_PURGE_ON_DELETE: &str = "purgeOnDelete";
const TYPE_DATABASE: &str = "database";
const TYPE_COLLECTION: &str = "collection";

/// String forms of the enums; one table per enum keeps encode and decode in sync.
const STATES: [(DescriptorState, &str); 3] = [
    (DescriptorState::Public, "public"),
    (DescriptorState::Dropping, "dropping"),
    (DescriptorState::Offline, "offline"),
];
const KINDS: [(CollectionKind, &str); 3] = [
    (CollectionKind::Document, "document"),
    (CollectionKind::Table, "table"),
    (CollectionKind::Timeseries, "timeseries"),
];
const STRATEGIES: [(ShardStrategy, &str); 2] = [
    (ShardStrategy::Hashed, "hashed"),
    (ShardStrategy::Range, "range"),
];
const GOALS: [(SurvivalGoal, &str); 2] = [
    (SurvivalGoal::Zone, "zone"),
    (SurvivalGoal::Region, "region"),
];
const LEVELS: [(ValidationLevel, &str); 3] = [
    (ValidationLevel::Off, "off"),
    (ValidationLevel::Strict, "strict"),
    (ValidationLevel::Moderate, "moderate"),
];
const ACTIONS: [(ValidationAction, &str); 2] = [
    (ValidationAction::Error, "error"),
    (ValidationAction::Warn, "warn"),
];

fn to_str<T: PartialEq + Copy>(table: &[(T, &'static str)], v: T) -> &'static str {
    // Every enum variant has a row (checked by the round-trip tests), so the fallback is dead.
    table.iter().find(|(t, _)| *t == v).map_or("", |(_, s)| s)
}

fn from_str<T: Copy>(table: &[(T, &'static str)], field: &str, s: &str) -> CatalogResult<T> {
    table
        .iter()
        .find(|(_, n)| *n == s)
        .map(|(t, _)| *t)
        .ok_or_else(|| CatalogError::corrupt(format!("{field}: unknown value {s:?}")))
}

fn version_value(version: u64) -> CatalogResult<Value> {
    i64::try_from(version)
        .map(Value::Int64)
        .map_err(|_| CatalogError::InvalidArgument("descriptor version above i64::MAX".into()))
}

fn s(v: &str) -> Value {
    Value::String(v.to_owned())
}

fn secs_value(field: &str, secs: u64) -> CatalogResult<Value> {
    i64::try_from(secs)
        .map(Value::Int64)
        .map_err(|_| CatalogError::InvalidArgument(format!("{field} above i64::MAX")))
}

/// Encodes a descriptor into its canonical `RDoc` bytes.
///
/// # Errors
/// [`CatalogError::InvalidArgument`] if the version exceeds `i64::MAX`; [`CatalogError::Doc`]
/// if the document codec rejects it (e.g. size limits).
pub fn encode_descriptor(desc: &Descriptor) -> CatalogResult<Vec<u8>> {
    let mut doc = Document::new();
    let format = match desc {
        Descriptor::Collection(c) if c.options.ttl.is_some() || c.options.revisions.is_some() => {
            CATALOG_FORMAT_V2
        }
        Descriptor::Database(d)
            if d.options.survival_goal != SurvivalGoal::Zone || d.options.xdc.is_some() =>
        {
            CATALOG_FORMAT
        }
        _ => CATALOG_FORMAT_V1,
    };
    doc.insert(F_FORMAT, Value::Int64(format));
    match desc {
        Descriptor::Database(d) => {
            doc.insert(F_TYPE, s(TYPE_DATABASE));
            doc.insert(F_ID, Value::Int64(i64::from(d.id)));
            doc.insert(F_NAME, s(&d.name));
            doc.insert(F_VERSION, version_value(d.version)?);
            doc.insert(F_STATE, s(to_str(&STATES, d.state)));
            let mut opts = Document::new();
            opts.insert(
                F_IMPLICIT,
                Value::Bool(d.options.implicit_collection_creation),
            );
            if d.options.survival_goal != SurvivalGoal::Zone {
                opts.insert(F_SURVIVAL, s(to_str(&GOALS, d.options.survival_goal)));
            }
            match &d.options.xdc {
                None => {}
                Some(XdcRole::Source) => {
                    opts.insert(F_XDC_ROLE, s("source"));
                }
                Some(XdcRole::Target { stream }) => {
                    opts.insert(F_XDC_ROLE, s("target"));
                    opts.insert(F_XDC_STREAM, s(stream));
                }
            }
            doc.insert(F_OPTIONS, Value::Object(opts));
        }
        Descriptor::Collection(c) => {
            doc.insert(F_TYPE, s(TYPE_COLLECTION));
            doc.insert(F_ID, Value::Int64(i64::from(c.id)));
            doc.insert(F_DATABASE_ID, Value::Int64(i64::from(c.database_id)));
            doc.insert(F_NAME, s(&c.name));
            doc.insert(F_KIND, s(to_str(&KINDS, c.kind)));
            doc.insert(F_VERSION, version_value(c.version)?);
            doc.insert(F_STATE, s(to_str(&STATES, c.state)));
            let mut shard = Document::new();
            shard.insert(F_STRATEGY, s(to_str(&STRATEGIES, c.shard_key.strategy)));
            shard.insert(
                F_FIELDS,
                Value::Array(c.shard_key.fields.iter().map(|f| s(f)).collect()),
            );
            doc.insert(F_SHARD_KEY, Value::Object(shard));
            let mut opts = Document::new();
            if let Some(v) = &c.options.validator {
                opts.insert(F_VALIDATOR, s(v));
            }
            opts.insert(F_LEVEL, s(to_str(&LEVELS, c.options.validation_level)));
            opts.insert(F_ACTION, s(to_str(&ACTIONS, c.options.validation_action)));
            if let Some(ttl) = &c.options.ttl {
                let mut t = Document::new();
                if let Some(secs) = ttl.expire_after_secs {
                    t.insert(F_EXPIRE_AFTER, secs_value(F_EXPIRE_AFTER, secs)?);
                }
                t.insert(F_RESET_ON_UPDATE, Value::Bool(ttl.reset_on_update));
                opts.insert(F_TTL, Value::Object(t));
            }
            if let Some(rev) = &c.options.revisions {
                let mut r = Document::new();
                r.insert(F_MAX_REVISIONS, Value::Int64(i64::from(rev.max_revisions)));
                if let Some(secs) = rev.max_age_secs {
                    r.insert(F_MAX_AGE, secs_value(F_MAX_AGE, secs)?);
                }
                r.insert(F_PURGE_ON_DELETE, Value::Bool(rev.purge_on_delete));
                opts.insert(F_REVISIONS, Value::Object(r));
            }
            doc.insert(F_OPTIONS, Value::Object(opts));
        }
    }
    Ok(rdoc::encode(&doc)?)
}

/// Strict field reader over one object: every field must be consumed exactly once.
struct Fields<'a> {
    doc: &'a Document,
    allowed: &'static [&'static str],
    ctx: &'static str,
}

impl<'a> Fields<'a> {
    fn new(
        doc: &'a Document,
        allowed: &'static [&'static str],
        ctx: &'static str,
    ) -> CatalogResult<Self> {
        if let Some((name, _)) = doc.iter().find(|(n, _)| !allowed.contains(n)) {
            return Err(CatalogError::corrupt(format!(
                "{ctx}: unknown field {name:?}"
            )));
        }
        Ok(Self { doc, allowed, ctx })
    }

    fn opt(&self, name: &str) -> Option<&'a Value> {
        debug_assert!(self.allowed.contains(&name), "field {name} not declared");
        self.doc.get(name)
    }

    fn req(&self, name: &str) -> CatalogResult<&'a Value> {
        self.opt(name)
            .ok_or_else(|| CatalogError::corrupt(format!("{}: missing field {name}", self.ctx)))
    }

    fn wrong(&self, name: &str, want: &str) -> CatalogError {
        CatalogError::corrupt(format!("{}: field {name} is not {want}", self.ctx))
    }

    fn string(&self, name: &str) -> CatalogResult<&'a str> {
        match self.req(name)? {
            Value::String(v) => Ok(v),
            _ => Err(self.wrong(name, "a string")),
        }
    }

    fn boolean(&self, name: &str) -> CatalogResult<bool> {
        match self.req(name)? {
            Value::Bool(v) => Ok(*v),
            _ => Err(self.wrong(name, "a bool")),
        }
    }

    /// An optional non-negative `int64` (seconds).
    fn opt_secs(&self, name: &str) -> CatalogResult<Option<u64>> {
        match self.opt(name) {
            None => Ok(None),
            Some(Value::Int64(v)) => u64::try_from(*v)
                .map(Some)
                .map_err(|_| self.wrong(name, "a non-negative int64")),
            Some(_) => Err(self.wrong(name, "an int64")),
        }
    }

    fn int(&self, name: &str) -> CatalogResult<i64> {
        match self.req(name)? {
            Value::Int64(v) => Ok(*v),
            _ => Err(self.wrong(name, "an int64")),
        }
    }

    fn id(&self, name: &str) -> CatalogResult<u32> {
        u32::try_from(self.int(name)?).map_err(|_| self.wrong(name, "a u32 id"))
    }

    fn version(&self) -> CatalogResult<u64> {
        u64::try_from(self.int(F_VERSION)?)
            .ok()
            .filter(|v| *v >= 1)
            .ok_or_else(|| self.wrong(F_VERSION, "a version >= 1"))
    }

    fn object(&self, name: &str) -> CatalogResult<&'a Document> {
        match self.req(name)? {
            Value::Object(v) => Ok(v),
            _ => Err(self.wrong(name, "an object")),
        }
    }
}

const DATABASE_FIELDS: &[&str] = &[
    F_FORMAT, F_TYPE, F_ID, F_NAME, F_VERSION, F_STATE, F_OPTIONS,
];
const COLLECTION_FIELDS: &[&str] = &[
    F_FORMAT,
    F_TYPE,
    F_ID,
    F_DATABASE_ID,
    F_NAME,
    F_KIND,
    F_VERSION,
    F_STATE,
    F_SHARD_KEY,
    F_OPTIONS,
];

/// Decodes a descriptor written by [`encode_descriptor`].
///
/// # Errors
/// [`CatalogError::Corrupt`] for bytes that are not a valid catalog-format-1, 2 or 3 descriptor
/// (including an unsupported `catalog_format`).
pub fn decode_descriptor(bytes: &[u8]) -> CatalogResult<Descriptor> {
    let doc =
        rdoc::decode(bytes).map_err(|e| CatalogError::corrupt(format!("descriptor RDoc: {e}")))?;
    let format = match doc.get(F_FORMAT) {
        Some(Value::Int64(v @ (CATALOG_FORMAT_V1 | CATALOG_FORMAT_V2 | CATALOG_FORMAT))) => *v,
        Some(Value::Int64(v)) => {
            return Err(CatalogError::corrupt(format!(
                "unsupported catalog_format {v}"
            )));
        }
        _ => return Err(CatalogError::corrupt("missing catalog_format")),
    };
    match doc.get(F_TYPE) {
        Some(Value::String(t))
            if t == TYPE_DATABASE && matches!(format, CATALOG_FORMAT_V1 | CATALOG_FORMAT) =>
        {
            decode_database(&doc, format)
        }
        Some(Value::String(t))
            if t == TYPE_COLLECTION && matches!(format, CATALOG_FORMAT_V1 | CATALOG_FORMAT_V2) =>
        {
            decode_collection(&doc, format)
        }
        _ => Err(CatalogError::corrupt("unknown descriptor type")),
    }
}

fn decode_database(doc: &Document, format: i64) -> CatalogResult<Descriptor> {
    let f = Fields::new(doc, DATABASE_FIELDS, "database descriptor")?;
    // Format 1 knows no survival goal: such a field there is corruption.
    let allowed: &'static [&'static str] = if format == CATALOG_FORMAT_V1 {
        &[F_IMPLICIT]
    } else {
        &[F_IMPLICIT, F_SURVIVAL, F_XDC_ROLE, F_XDC_STREAM]
    };
    let o = Fields::new(f.object(F_OPTIONS)?, allowed, "database options")?;
    let implicit = match o.req(F_IMPLICIT)? {
        Value::Bool(b) => *b,
        _ => return Err(o.wrong(F_IMPLICIT, "a bool")),
    };
    let goal = if format == CATALOG_FORMAT_V1 {
        None
    } else {
        o.opt(F_SURVIVAL)
    };
    let survival_goal = match goal {
        None => SurvivalGoal::Zone,
        Some(Value::String(g)) => from_str(&GOALS, F_SURVIVAL, g)?,
        Some(_) => return Err(o.wrong(F_SURVIVAL, "a string")),
    };
    let text = |name: &str| match o.opt(name) {
        None => Ok(None),
        Some(Value::String(v)) => Ok(Some(v.as_str())),
        Some(_) => Err(o.wrong(name, "a string")),
    };
    let (role, stream) = if format == CATALOG_FORMAT_V1 {
        (None, None)
    } else {
        (text(F_XDC_ROLE)?, text(F_XDC_STREAM)?)
    };
    let xdc = match (role, stream) {
        (None, None) => None,
        (Some("source"), None) => Some(XdcRole::Source),
        (Some("target"), Some(stream)) if !stream.is_empty() => Some(XdcRole::Target {
            stream: stream.to_owned(),
        }),
        _ => {
            return Err(CatalogError::corrupt(
                "database options: bad xdcRole/xdcStream",
            ));
        }
    };
    // The encoder writes format 3 only for a goal other than `zone` or an XDC role (as format
    // 2 for TTL).
    if format == CATALOG_FORMAT && survival_goal == SurvivalGoal::Zone && xdc.is_none() {
        return Err(CatalogError::corrupt(
            "database descriptor of catalog_format 3 without a survival goal or an XDC role",
        ));
    }
    Ok(Descriptor::Database(DatabaseDescriptor {
        id: f.id(F_ID)?,
        name: f.string(F_NAME)?.to_owned(),
        version: f.version()?,
        state: from_str(&STATES, F_STATE, f.string(F_STATE)?)?,
        options: DatabaseOptions {
            implicit_collection_creation: implicit,
            survival_goal,
            xdc,
        },
    }))
}

fn decode_collection(doc: &Document, format: i64) -> CatalogResult<Descriptor> {
    let f = Fields::new(doc, COLLECTION_FIELDS, "collection descriptor")?;
    let sk = Fields::new(f.object(F_SHARD_KEY)?, &[F_STRATEGY, F_FIELDS], "shard key")?;
    let fields = match sk.req(F_FIELDS)? {
        Value::Array(items) if !items.is_empty() => items
            .iter()
            .map(|v| match v {
                Value::String(s) => Ok(s.clone()),
                _ => Err(sk.wrong(F_FIELDS, "an array of strings")),
            })
            .collect::<CatalogResult<Vec<_>>>()?,
        _ => return Err(sk.wrong(F_FIELDS, "a non-empty array")),
    };
    // Format 1 knows no TTL or revision options: such a field there is corruption.
    let allowed: &'static [&'static str] = if format == CATALOG_FORMAT_V1 {
        &[F_VALIDATOR, F_LEVEL, F_ACTION]
    } else {
        &[F_VALIDATOR, F_LEVEL, F_ACTION, F_TTL, F_REVISIONS]
    };
    let o = Fields::new(f.object(F_OPTIONS)?, allowed, "collection options")?;
    let v2 = format != CATALOG_FORMAT_V1;
    let ttl = match v2.then(|| o.opt(F_TTL)).flatten() {
        None => None,
        Some(Value::Object(t)) => {
            let t = Fields::new(t, &[F_EXPIRE_AFTER, F_RESET_ON_UPDATE], "ttl options")?;
            Some(TtlOptions {
                expire_after_secs: t.opt_secs(F_EXPIRE_AFTER)?,
                reset_on_update: t.boolean(F_RESET_ON_UPDATE)?,
            })
        }
        Some(_) => return Err(o.wrong(F_TTL, "an object")),
    };
    let revisions = match v2.then(|| o.opt(F_REVISIONS)).flatten() {
        None => None,
        Some(Value::Object(r)) => {
            let r = Fields::new(
                r,
                &[F_MAX_REVISIONS, F_MAX_AGE, F_PURGE_ON_DELETE],
                "revision options",
            )?;
            let max_revisions = u32::try_from(r.int(F_MAX_REVISIONS)?)
                .ok()
                .filter(|m| *m >= 1)
                .ok_or_else(|| r.wrong(F_MAX_REVISIONS, "a u32 >= 1"))?;
            Some(RevisionOptions {
                max_revisions,
                max_age_secs: r.opt_secs(F_MAX_AGE)?,
                purge_on_delete: r.boolean(F_PURGE_ON_DELETE)?,
            })
        }
        Some(_) => return Err(o.wrong(F_REVISIONS, "an object")),
    };
    if v2 && ttl.is_none() && revisions.is_none() {
        // The encoder writes format 2 only with one of them.
        return Err(CatalogError::corrupt(
            "catalog_format 2 collection without ttl or revisions",
        ));
    }
    let validator = match o.opt(F_VALIDATOR) {
        None => None,
        Some(Value::String(v)) => Some(v.clone()),
        Some(_) => return Err(o.wrong(F_VALIDATOR, "a string")),
    };
    Ok(Descriptor::Collection(CollectionDescriptor {
        id: f.id(F_ID)?,
        database_id: f.id(F_DATABASE_ID)?,
        name: f.string(F_NAME)?.to_owned(),
        kind: from_str(&KINDS, F_KIND, f.string(F_KIND)?)?,
        version: f.version()?,
        state: from_str(&STATES, F_STATE, f.string(F_STATE)?)?,
        shard_key: ShardKey {
            strategy: from_str(&STRATEGIES, F_STRATEGY, sk.string(F_STRATEGY)?)?,
            fields,
        },
        options: CollectionOptions {
            validator,
            validation_level: from_str(&LEVELS, F_LEVEL, o.string(F_LEVEL)?)?,
            validation_action: from_str(&ACTIONS, F_ACTION, o.string(F_ACTION)?)?,
            ttl,
            revisions,
        },
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn db() -> Descriptor {
        Descriptor::Database(DatabaseDescriptor {
            id: 100,
            name: "shop".into(),
            version: 1,
            state: DescriptorState::Public,
            options: DatabaseOptions::default(),
        })
    }

    #[test]
    fn database_round_trip() {
        let bytes = encode_descriptor(&db()).unwrap();
        assert_eq!(decode_descriptor(&bytes).unwrap(), db());
    }

    #[test]
    fn rejects_unknown_field_and_format() {
        let mut doc = rdoc::decode(&encode_descriptor(&db()).unwrap()).unwrap();
        doc.insert("extra", Value::Null);
        let err = decode_descriptor(&rdoc::encode(&doc).unwrap()).unwrap_err();
        assert!(matches!(err, CatalogError::Corrupt(_)), "{err}");
        doc = rdoc::decode(&encode_descriptor(&db()).unwrap()).unwrap();
        doc.insert(F_FORMAT, Value::Int64(4));
        let err = decode_descriptor(&rdoc::encode(&doc).unwrap()).unwrap_err();
        assert!(err.to_string().contains("catalog_format 4"), "{err}");
        assert!(decode_descriptor(b"junk").is_err());
    }

    #[test]
    fn rejects_out_of_range_id_and_zero_version() {
        let mut doc = rdoc::decode(&encode_descriptor(&db()).unwrap()).unwrap();
        doc.insert(F_ID, Value::Int64(i64::from(u32::MAX) + 1));
        assert!(decode_descriptor(&rdoc::encode(&doc).unwrap()).is_err());
        doc = rdoc::decode(&encode_descriptor(&db()).unwrap()).unwrap();
        doc.insert(F_VERSION, Value::Int64(0));
        assert!(decode_descriptor(&rdoc::encode(&doc).unwrap()).is_err());
    }

    /// FR-MDC-002, PD-770: format 3 only for a database with a survival goal other than
    /// `zone`; format 1 never carries one, format 3 always does, and no collection is format 3.
    #[test]
    fn tc_mdc_002_format_3_only_with_a_survival_goal() {
        let region = Descriptor::Database(DatabaseDescriptor {
            options: DatabaseOptions {
                survival_goal: SurvivalGoal::Region,
                ..DatabaseOptions::default()
            },
            ..match db() {
                Descriptor::Database(d) => d,
                Descriptor::Collection(_) => unreachable!(),
            }
        });
        let bytes = encode_descriptor(&region).unwrap();
        assert_eq!(decode_descriptor(&bytes).unwrap(), region);
        let mut doc = rdoc::decode(&bytes).unwrap();
        assert_eq!(doc.get(F_FORMAT), Some(&Value::Int64(3)));
        // The goal under format 1 is corruption.
        doc.insert(F_FORMAT, Value::Int64(1));
        assert!(decode_descriptor(&rdoc::encode(&doc).unwrap()).is_err());
        // Format 3 without a goal, or with `zone`, was not written by the encoder.
        let mut plain = rdoc::decode(&encode_descriptor(&db()).unwrap()).unwrap();
        assert_eq!(plain.get(F_FORMAT), Some(&Value::Int64(1)));
        plain.insert(F_FORMAT, Value::Int64(3));
        assert!(decode_descriptor(&rdoc::encode(&plain).unwrap()).is_err());
        let Some(Value::Object(opts)) = plain.get_mut(F_OPTIONS) else {
            unreachable!()
        };
        opts.insert(F_SURVIVAL, Value::String("zone".into()));
        assert!(decode_descriptor(&rdoc::encode(&plain).unwrap()).is_err());
        // An unknown goal, and a collection of format 3.
        let Some(Value::Object(opts)) = plain.get_mut(F_OPTIONS) else {
            unreachable!()
        };
        opts.insert(F_SURVIVAL, Value::String("planet".into()));
        assert!(decode_descriptor(&rdoc::encode(&plain).unwrap()).is_err());
        let mut c =
            rdoc::decode(&encode_descriptor(&coll(CollectionOptions::default())).unwrap()).unwrap();
        c.insert(F_FORMAT, Value::Int64(3));
        assert!(decode_descriptor(&rdoc::encode(&c).unwrap()).is_err());
    }

    /// ADR-049 point 7: `xdcStream` exactly with `xdcRole = "target"`, never under format 1.
    #[test]
    fn adr_049_xdc_role_is_format_3_and_strict() {
        let with = |opts: &[(&str, &str)]| {
            let mut doc = rdoc::decode(&encode_descriptor(&db()).unwrap()).unwrap();
            doc.insert(F_FORMAT, Value::Int64(3));
            let Some(Value::Object(o)) = doc.get_mut(F_OPTIONS) else {
                unreachable!()
            };
            for (k, v) in opts {
                o.insert(*k, Value::String((*v).into()));
            }
            decode_descriptor(&rdoc::encode(&doc).unwrap())
        };
        assert!(with(&[(F_XDC_ROLE, "source")]).is_ok());
        assert!(with(&[(F_XDC_ROLE, "target"), (F_XDC_STREAM, "s")]).is_ok());
        for bad in [
            &[(F_XDC_ROLE, "target")][..],
            &[(F_XDC_ROLE, "source"), (F_XDC_STREAM, "s")][..],
            &[(F_XDC_STREAM, "s")][..],
            &[(F_XDC_ROLE, "mirror")][..],
            &[(F_XDC_ROLE, "target"), (F_XDC_STREAM, "")][..],
        ] {
            assert!(with(bad).is_err(), "{bad:?}");
        }
        // Under format 1 the role is corruption.
        let mut doc = rdoc::decode(&encode_descriptor(&db()).unwrap()).unwrap();
        let Some(Value::Object(o)) = doc.get_mut(F_OPTIONS) else {
            unreachable!()
        };
        o.insert(F_XDC_ROLE, Value::String("source".into()));
        assert!(decode_descriptor(&rdoc::encode(&doc).unwrap()).is_err());
    }

    fn coll(options: CollectionOptions) -> Descriptor {
        Descriptor::Collection(CollectionDescriptor {
            id: 101,
            database_id: 100,
            name: "c".into(),
            kind: CollectionKind::Document,
            version: 1,
            state: DescriptorState::Public,
            shard_key: ShardKey::default(),
            options,
        })
    }

    /// PD-281: format 2 only with TTL or revisions; format 1 never carries them.
    #[test]
    fn format_2_only_with_ttl_or_revisions() {
        let with_ttl = coll(CollectionOptions {
            ttl: Some(TtlOptions::default()),
            ..CollectionOptions::default()
        });
        let bytes = encode_descriptor(&with_ttl).unwrap();
        assert_eq!(decode_descriptor(&bytes).unwrap(), with_ttl);
        let mut doc = rdoc::decode(&bytes).unwrap();
        assert_eq!(doc.get(F_FORMAT), Some(&Value::Int64(2)));
        // The same options under format 1 are corruption.
        doc.insert(F_FORMAT, Value::Int64(1));
        assert!(decode_descriptor(&rdoc::encode(&doc).unwrap()).is_err());
        // Format 2 without either option was not written by the encoder.
        let mut plain =
            rdoc::decode(&encode_descriptor(&coll(CollectionOptions::default())).unwrap()).unwrap();
        plain.insert(F_FORMAT, Value::Int64(2));
        assert!(decode_descriptor(&rdoc::encode(&plain).unwrap()).is_err());
        // maxRevisions 0 is invalid.
        let rev = coll(CollectionOptions {
            revisions: Some(RevisionOptions {
                max_revisions: 0,
                ..RevisionOptions::default()
            }),
            ..CollectionOptions::default()
        });
        assert!(decode_descriptor(&encode_descriptor(&rev).unwrap()).is_err());
    }
}
