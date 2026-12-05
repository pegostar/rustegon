// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The DDL subset of RGQL (query-language.md §11) the embedded API executes through its
//! catalog methods: `CREATE DATABASE`, `CREATE COLLECTION [WITH (…)]`, `ALTER COLLECTION … SET
//! (…)`, `CREATE [UNIQUE] INDEX` (options `sparse`, `partial`, `hidden`, `include`) and
//! `DROP INDEX`. Collection options (M8a, *Provisional* PD-280, PD-283):
//! - `ttl`: a duration (`'30 days'`, or seconds as an integer > 0) = default TTL, `true` = TTL on
//!   with `_expiresAt` only, `false` / `null` = off (FR-TTL-001);
//! - `ttl_reset_on_update`: bool, the default TTL counts from `_updatedAt` (needs `ttl`);
//! - `revisions`: `{enabled, max, max_age, purge_on_delete}` (FR-REV-001; `max_age` a duration
//!   or seconds), `true` = defaults, `false` / `null` = off.
//!
//! `CREATE TTL INDEX name ON c (field) EXPIRE AFTER d` (M8a, indexing.md §5.4) takes a duration
//! of at least 0 s (interval text or seconds) and needs TTL on in the collection (DEC-027).
//!
//! `CREATE CHANGE SUBSCRIPTION name ON coll [WHERE expr]` (FR-CDC-005, PD-336) creates a
//! durable data subscription on the collection, from now, with the defaults of gRPC
//! `CreateSubscription` (`single` mode, `ack_timeout` 60 s, batches of 4096, no images); the
//! filter is the predicate's canonical text, checked like a `CreateSubscription` filter.
//!
//! `ALTER COLLECTION … SET` changes only the options it names. Database options, full-text /
//! vector / geo / local indexes and the other DDL statements belong to later milestones and are
//! rejected as unsupported.

use rustegon_catalog::{
    CollectionOptions, CollectionSpec, DatabaseOptions, IndexField, IndexKind, IndexSpec,
    RevisionOptions, TtlOptions,
};
use rustegon_cdc::{
    Scope,
    subscription::{DEFAULT_ACK_TIMEOUT, MAX_BATCH, Mode, SubscriptionSpec},
};
use rustegon_common::Error;
use rustegon_doc::{Document, Value};
use rustegon_query::{
    Params, QueryResult, Statement,
    ast::{AlterCollectionAction, CreateIndex, Expr, IndexType, OptionItem, Path, Segment},
    bind::ExprBinder,
    error::{invalid, unsupported},
    expr::func_date::parse_interval,
    plan::rewrite::fold_constant,
    print::print_expr,
};

use super::EmbeddedDb;

/// Whether `stmt` is DDL handled here.
pub(super) fn is_ddl(stmt: &Statement) -> bool {
    matches!(
        stmt,
        Statement::CreateDatabase { .. }
            | Statement::CreateCollection { .. }
            | Statement::AlterCollection { .. }
            | Statement::CreateIndex(_)
            | Statement::DropIndex { .. }
            | Statement::CreateChangeSubscription { .. }
    )
}

/// Executes a DDL statement (each in its own transaction).
pub(super) fn run(
    db: &EmbeddedDb,
    session_db: &str,
    stmt: &Statement,
    params: &Params,
) -> Result<QueryResult, Error> {
    match stmt {
        Statement::CreateDatabase { name, options } => {
            no_options(options, "database options")?;
            db.create_database(name, &DatabaseOptions::default())?;
        }
        Statement::CreateCollection { name, options } => {
            let database = name.database.as_deref().unwrap_or(session_db);
            let mut spec = CollectionSpec::document(name.name.clone());
            apply_options(&mut spec.options, options, params)?;
            db.create_collection(database, &spec)?;
        }
        Statement::AlterCollection {
            name,
            action: AlterCollectionAction::SetOptions { options },
        } => {
            let database = name.database.as_deref().unwrap_or(session_db);
            let current = db
                .collection(database, &name.name)?
                .ok_or_else(|| invalid(format!("collection not found: {}", name.name)))?;
            let mut changed = current.options.clone();
            apply_options(&mut changed, options, params)?;
            db.set_collection_options(database, &name.name, &changed)?;
        }
        Statement::AlterCollection {
            name,
            action:
                AlterCollectionAction::SetRevisions {
                    disabled,
                    max,
                    max_age,
                    purge_on_delete,
                },
        } => {
            let database = name.database.as_deref().unwrap_or(session_db);
            let current = db
                .collection(database, &name.name)?
                .ok_or_else(|| invalid(format!("collection not found: {}", name.name)))?;
            // The same fields as `SET (revisions = {…})`, so both forms share one validation.
            let mut fields = Document::new();
            fields.insert("enabled", Value::Bool(!disabled));
            if let Some(m) = max {
                fields.insert("max", constant("MAX", m, params)?);
            }
            if let Some(d) = max_age {
                let Value::Int64(amount) = constant("MAX AGE", &d.amount, params)? else {
                    return Err(invalid("revisions: MAX AGE needs an integer amount"));
                };
                fields.insert("max_age", Value::String(format!("{amount} {}", d.unit)));
            }
            if let Some(p) = purge_on_delete {
                fields.insert("purge_on_delete", constant("PURGE ON DELETE", p, params)?);
            }
            let mut changed = current.options.clone();
            changed.revisions = revision_options(changed.revisions, &Value::Object(fields))?;
            db.set_collection_options(database, &name.name, &changed)?;
        }
        Statement::CreateIndex(ci) => {
            let database = ci.on.database.as_deref().unwrap_or(session_db);
            db.create_index(database, &ci.on.name, &index_spec(ci, params)?)?;
        }
        Statement::DropIndex { name } => {
            let database = name.collection.database.as_deref().unwrap_or(session_db);
            db.drop_index(database, &name.collection.name, &name.index)?;
        }
        Statement::CreateChangeSubscription { name, on, filter } => {
            let database = on.database.as_deref().unwrap_or(session_db);
            let spec = SubscriptionSpec {
                name: name.clone(),
                scope: Scope::Collection(database.to_owned(), on.name.clone()),
                filter: filter.as_ref().map(print_expr),
                full_document: false,
                before: false,
                mode: Mode::Single,
                ack_timeout: DEFAULT_ACK_TIMEOUT,
                batch_max: MAX_BATCH,
            };
            db.create_change_subscription(spec, None)?;
        }
        _ => return Err(unsupported("this DDL statement", "a later milestone")),
    }
    Ok(QueryResult::default())
}

/// The constant value of the DDL operand `what`.
fn constant(what: &str, e: &Expr, params: &Params) -> Result<Value, Error> {
    fold_constant(ExprBinder::new(params, None).bind(e)?)
        .ok_or_else(|| invalid(format!("{what} must be a constant")))
}

/// Seconds of a duration option: interval text (`'30 days'`) or an integer number of seconds,
/// at least one second.
fn duration_secs(name: &str, v: &Value) -> Result<u64, Error> {
    duration_at_least(name, v, 1)
}

/// Seconds of a duration (as [`duration_secs`]), at least `min`.
fn duration_at_least(name: &str, v: &Value, min: u64) -> Result<u64, Error> {
    let bad = || invalid(format!("{name}: expected a duration of at least {min} s"));
    let secs = match v {
        Value::String(s) => parse_interval(s).ok_or_else(bad)? / 1000,
        Value::Int64(n) => *n,
        _ => return Err(bad()),
    };
    u64::try_from(secs)
        .ok()
        .filter(|s| *s >= min)
        .ok_or_else(bad)
}

/// Applies `CREATE COLLECTION … WITH (…)` / `ALTER COLLECTION … SET (…)` options to `options`
/// (module docs).
fn apply_options(
    options: &mut CollectionOptions,
    items: &[OptionItem],
    params: &Params,
) -> Result<(), Error> {
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        let mut eb = ExprBinder::new(params, None);
        let name = item.name.to_ascii_lowercase();
        let v = fold_constant(eb.bind(&item.value)?)
            .ok_or_else(|| invalid(format!("option {name} must be a constant")))?;
        values.push((name, v));
    }
    apply_option_values(options, &values)
}

/// [`apply_options`] over already-evaluated `(name, value)` options, as the bulk import
/// header and other structured APIs carry them (`EmbeddedDb::collection_options`).
pub(super) fn apply_option_values(
    options: &mut CollectionOptions,
    items: &[(String, Value)],
) -> Result<(), Error> {
    let mut reset_on_update = None;
    for (name, v) in items {
        let name = name.to_ascii_lowercase();
        let v = v.clone();
        match name.as_str() {
            "ttl" => {
                options.ttl = match &v {
                    Value::Null | Value::Bool(false) => None,
                    Value::Bool(true) => Some(TtlOptions {
                        expire_after_secs: None,
                        ..options.ttl.unwrap_or_default()
                    }),
                    other => Some(TtlOptions {
                        expire_after_secs: Some(duration_secs(&name, other)?),
                        ..options.ttl.unwrap_or_default()
                    }),
                };
            }
            "ttl_reset_on_update" => match v {
                Value::Bool(b) => reset_on_update = Some(b),
                _ => return Err(invalid("ttl_reset_on_update: expected a bool")),
            },
            "revisions" => options.revisions = revision_options(options.revisions, &v)?,
            other => {
                return Err(unsupported(
                    &format!("collection option {other}"),
                    "a later milestone",
                ));
            }
        }
    }
    if let Some(reset) = reset_on_update {
        let ttl = options
            .ttl
            .as_mut()
            .ok_or_else(|| invalid("ttl_reset_on_update needs ttl"))?;
        ttl.reset_on_update = reset;
    }
    Ok(())
}

/// The `revisions` option (module docs) applied over `current`.
fn revision_options(
    current: Option<RevisionOptions>,
    v: &Value,
) -> Result<Option<RevisionOptions>, Error> {
    let fields = match v {
        Value::Null | Value::Bool(false) => return Ok(None),
        Value::Bool(true) => return Ok(Some(current.unwrap_or_default())),
        Value::Object(fields) => fields,
        _ => return Err(invalid("revisions: expected an object or a bool")),
    };
    let mut rev = current.unwrap_or_default();
    let mut enabled = true;
    for (field, value) in fields.iter() {
        match (field.to_ascii_lowercase().as_str(), value) {
            ("enabled", Value::Bool(b)) => enabled = *b,
            ("max", Value::Int64(n)) => {
                rev.max_revisions = u32::try_from(*n)
                    .ok()
                    .filter(|m| *m >= 1)
                    .ok_or_else(|| invalid("revisions: max must be between 1 and 2^32-1"))?;
            }
            ("max_age", Value::Null) => rev.max_age_secs = None,
            ("max_age", other) => {
                rev.max_age_secs = Some(duration_secs("revisions.max_age", other)?);
            }
            ("purge_on_delete", Value::Bool(b)) => rev.purge_on_delete = *b,
            (other, _) => return Err(invalid(format!("revisions: invalid field {other}"))),
        }
    }
    Ok(enabled.then_some(rev))
}

fn no_options(options: &[OptionItem], what: &str) -> Result<(), Error> {
    if options.is_empty() {
        Ok(())
    } else {
        Err(unsupported(what, "a later milestone"))
    }
}

/// The dotted path of an index key (wildcard keys `a.**` / `**` are written as one quoted
/// segment, `` `a.**` ``, and kept verbatim).
fn key_path(path: &Path) -> Result<String, Error> {
    let mut out = String::new();
    for seg in &path.0 {
        if !out.is_empty() {
            out.push('.');
        }
        match seg {
            Segment::Field(n) if n == "**" || n.ends_with(".**") || !n.contains('.') => {
                out.push_str(n);
            }
            Segment::Field(n) => {
                out.push('`');
                out.push_str(n);
                out.push('`');
            }
            Segment::Position(p) => out.push_str(&p.to_string()),
            Segment::Index(_) | Segment::Each => {
                return Err(invalid("an index key must be a field path"));
            }
        }
    }
    Ok(out)
}

pub(super) fn index_spec(ci: &CreateIndex, params: &Params) -> Result<IndexSpec, Error> {
    let unique = match ci.index_type {
        IndexType::Standard | IndexType::Ttl => false,
        IndexType::Unique => true,
        IndexType::Fulltext => return Err(unsupported("full-text indexes", "M7")),
        IndexType::Vector => return Err(unsupported("vector indexes", "M9")),
        IndexType::Geo => return Err(unsupported("geospatial indexes", "M7")),
        IndexType::Local => return Err(unsupported("local (table) indexes", "M8")),
    };
    let kind = match (ci.index_type, &ci.expire_after) {
        (IndexType::Ttl, Some(e)) => IndexKind::Ttl {
            // 0 s: the document expires at the field's own datetime (MongoDB's
            // `expireAfterSeconds: 0`).
            expire_after_secs: duration_at_least(
                "EXPIRE AFTER",
                &constant("EXPIRE AFTER", e, params)?,
                0,
            )?,
        },
        (IndexType::Ttl, None) => return Err(invalid("a TTL index needs EXPIRE AFTER")),
        (_, Some(_)) => return Err(invalid("EXPIRE AFTER is only for TTL indexes")),
        (_, None) => IndexKind::Secondary,
    };
    let mut fields = Vec::with_capacity(ci.keys.len());
    for k in &ci.keys {
        if k.analyzer.is_some() || k.boost.is_some() {
            return Err(unsupported("full-text key options", "M7"));
        }
        let p = key_path(&k.path)?;
        fields.push(if k.descending {
            IndexField::desc(p)
        } else {
            IndexField::asc(p)
        });
    }
    let mut spec = IndexSpec::new(ci.name.clone(), fields);
    spec.unique = unique;
    spec.kind = kind;
    for item in &ci.options {
        let mut eb = ExprBinder::new(params, None);
        let v = fold_constant(eb.bind(&item.value)?);
        let bad = || invalid(format!("invalid value for index option {}", item.name));
        match (item.name.to_ascii_lowercase().as_str(), v) {
            ("sparse", Some(Value::Bool(b))) => spec.sparse = b,
            ("hidden", Some(Value::Bool(b))) => spec.hidden = b,
            ("unique", Some(Value::Bool(b))) => spec.unique = b,
            ("partial", Some(Value::String(s))) => spec.partial = Some(s),
            ("include", Some(Value::Array(items))) => {
                spec.include = items
                    .into_iter()
                    .map(|v| match v {
                        Value::String(s) => Ok(s),
                        _ => Err(bad()),
                    })
                    .collect::<Result<_, _>>()?;
            }
            ("sparse" | "hidden" | "unique" | "partial" | "include", _) => return Err(bad()),
            (other, _) => return Err(invalid(format!("unknown index option {other}"))),
        }
    }
    Ok(spec)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use rustegon_query::parse_statement;

    use super::*;

    fn spec(text: &str) -> Result<IndexSpec, Error> {
        match parse_statement(text).unwrap() {
            Statement::CreateIndex(ci) => index_spec(&ci, &Params::new()),
            other => panic!("{other:?}"),
        }
    }

    /// RGQL `CREATE TTL INDEX … EXPIRE AFTER d` binds to a TTL index spec (FR-TTL-001,
    /// indexing.md §5.4).
    #[test]
    fn fr_ttl_001_create_ttl_index_binds_expire_after() {
        let s =
            spec("CREATE TTL INDEX t ON shop.sessions (lastSeen) EXPIRE AFTER '30 days'").unwrap();
        assert_eq!(
            s.kind,
            IndexKind::Ttl {
                expire_after_secs: 2_592_000
            }
        );
        assert_eq!(s.fields, vec![IndexField::asc("lastSeen")]);
        assert!(!s.unique);
        let zero = spec("CREATE TTL INDEX t ON s (at) EXPIRE AFTER 0").unwrap();
        assert_eq!(
            zero.kind,
            IndexKind::Ttl {
                expire_after_secs: 0
            }
        );
        assert_eq!(
            spec("CREATE INDEX t ON s (at)").unwrap().kind,
            IndexKind::Secondary
        );
        for bad in [
            "CREATE TTL INDEX t ON s (at)",
            "CREATE TTL INDEX t ON s (at) EXPIRE AFTER -5",
            "CREATE UNIQUE INDEX t ON s (at) EXPIRE AFTER 5",
        ] {
            assert!(spec(bad).is_err(), "{bad}");
        }
    }
}
