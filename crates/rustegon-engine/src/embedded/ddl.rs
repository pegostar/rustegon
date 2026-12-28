// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The DDL subset of RGQL (query-language.md §11) the embedded API executes through its
//! catalog methods: `CREATE DATABASE`, `CREATE COLLECTION [WITH (…)]`, `ALTER COLLECTION … SET
//! (…)`, `CREATE [UNIQUE] INDEX` (options `sparse`, `partial`, `hidden`, `include`), `ALTER
//! INDEX … SET HIDDEN | VISIBLE`, `DROP INDEX`, `DROP COLLECTION` and `DROP DATABASE`. Collection options (M8a, *Provisional* PD-280, PD-283):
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
//! `CREATE COLLECTION … WITH (shard_key = hashed(_id) | range(_id))` sets the immutable shard
//! key (FR-SHD-002, PD-601). `ALTER COLLECTION … SPLIT AT` takes `_id` values and, in a hashed
//! collection, `hash_bucket(n)` bucket starts (PD-573, PD-575 (a), PD-600); `UNSPLIT AT` takes
//! the same points and forgets them, so they are no longer sticky boundaries (PD-592).
//!
//! `ALTER COLLECTION … SET` changes only the options it names. `CREATE DATABASE` takes
//! `survival_goal` only (FR-MDC-002). Other database options, full-text /
//! vector / geo / local indexes and the other DDL statements belong to later milestones and are
//! rejected as unsupported.

use rustegon_catalog::{
    CollectionOptions, CollectionSpec, DatabaseOptions, IndexField, IndexKind, IndexSpec,
    RevisionOptions, ShardKey, ShardStrategy, SurvivalGoal, TtlOptions,
};
use rustegon_cdc::{
    Scope,
    subscription::{DEFAULT_ACK_TIMEOUT, MAX_BATCH, Mode, SubscriptionSpec},
};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Document, Value,
    keyspace::{Family, ShardHash, family_prefix},
};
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

/// The database option of FR-MDC-002.
const SURVIVAL_GOAL: &str = "survival_goal";

/// Whether `stmt` is DDL handled here (each statement in transactions of its own).
#[must_use]
pub fn is_ddl(stmt: &Statement) -> bool {
    matches!(
        stmt,
        Statement::CreateDatabase { .. }
            | Statement::CreateCollection { .. }
            | Statement::AlterCollection { .. }
            | Statement::CreateIndex(_)
            | Statement::AlterIndex { .. }
            | Statement::DropIndex { .. }
            | Statement::DropCollection { .. }
            | Statement::DropDatabase { .. }
            | Statement::CreateChangeSubscription { .. }
    )
}

/// Executes a DDL statement (each in its own transaction).
#[allow(clippy::too_many_lines)] // One flat dispatch over the DDL statements.
pub(super) fn run(
    db: &EmbeddedDb,
    session_db: &str,
    stmt: &Statement,
    params: &Params,
) -> Result<QueryResult, Error> {
    match stmt {
        Statement::CreateDatabase { name, options } => {
            // `survival_goal` (FR-MDC-002, PD-770); the other database options are later.
            let (goal, rest): (Vec<OptionItem>, Vec<OptionItem>) = options
                .iter()
                .cloned()
                .partition(|o| o.name.eq_ignore_ascii_case(SURVIVAL_GOAL));
            no_options(&rest, "database options")?;
            let mut database = DatabaseOptions::default();
            match goal.as_slice() {
                [] => {}
                [item] => {
                    let Value::String(text) = constant(SURVIVAL_GOAL, &item.value, params)? else {
                        return Err(invalid("survival_goal must be a string")
                            .with_detail("option", SURVIVAL_GOAL));
                    };
                    database.survival_goal = SurvivalGoal::from_option(&text)
                        .map_err(|e| invalid(e).with_detail("option", SURVIVAL_GOAL))?;
                }
                _ => return Err(invalid("survival_goal given more than once")),
            }
            db.create_database(name, &database)?;
        }
        Statement::CreateCollection { name, options } => {
            let database = name.database.as_deref().unwrap_or(session_db);
            let mut spec = CollectionSpec::document(name.name.clone());
            let (shard, rest): (Vec<OptionItem>, Vec<OptionItem>) = options
                .iter()
                .cloned()
                .partition(|o| o.name.eq_ignore_ascii_case("shard_key"));
            match shard.as_slice() {
                [] => {}
                [item] => spec.shard_key = shard_key(&item.value)?,
                _ => return Err(invalid("shard_key given more than once")),
            }
            apply_options(&mut spec.options, &rest, params)?;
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
        Statement::AlterCollection {
            name,
            action:
                action @ (AlterCollectionAction::SplitAt { points }
                | AlterCollectionAction::UnsplitAt { points }),
        } => {
            // `UNSPLIT AT` (PD-592) forgets the requested points; the boundaries stay until
            // the merge queue merges across them (`merge_due`), which it may do from now on.
            let split = matches!(action, AlterCollectionAction::SplitAt { .. });
            let what = if split { "SPLIT AT" } else { "UNSPLIT AT" };
            let keys = split_keys(what, db, session_db, name, points, params)?;
            if split {
                db.split_at(&keys)?;
            } else {
                db.unsplit_at(&keys)?;
            }
        }
        Statement::CreateIndex(ci) => {
            let database = ci.on.database.as_deref().unwrap_or(session_db);
            db.create_index(database, &ci.on.name, &index_spec(ci, params)?)?;
        }
        Statement::DropIndex { name } => {
            let database = name.collection.database.as_deref().unwrap_or(session_db);
            db.drop_index(database, &name.collection.name, &name.index)?;
        }
        Statement::AlterIndex { name, hidden } => {
            let database = name.collection.database.as_deref().unwrap_or(session_db);
            db.set_index_hidden(database, &name.collection.name, &name.index, *hidden)?;
        }
        Statement::DropCollection { name } => {
            let database = name.database.as_deref().unwrap_or(session_db);
            if !db.drop_collection(database, &name.name)? {
                return Err(not_found("collection", &name.name));
            }
        }
        Statement::DropDatabase { name } => {
            if !db.drop_database(name)? {
                return Err(not_found("database", name));
            }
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

/// The error of the drop RPCs for an object that does not exist.
fn not_found(kind: &str, name: &str) -> Error {
    Error::new(ErrorCode::NotFound, format!("{kind} {name} not found")).with_detail("kind", kind)
}

/// The split keys of `ALTER COLLECTION … SPLIT AT` / `UNSPLIT AT` (distributed-architecture.md
/// §4; PD-573, PD-592), sorted and without duplicates; `what` names the statement in errors.
fn split_keys(
    what: &str,
    db: &EmbeddedDb,
    session_db: &str,
    name: &rustegon_query::ast::QualifiedName,
    points: &[Vec<Expr>],
    params: &Params,
) -> Result<Vec<Vec<u8>>, Error> {
    // Manual split points (distributed-architecture.md §4; PD-573): each point is the
    // `_id` of a document, which starts a range (its whole key family on the right).
    let database = name.database.as_deref().unwrap_or(session_db);
    let coll = db
        .collection(database, &name.name)?
        .ok_or_else(|| invalid(format!("collection not found: {}", name.name)))?;
    let hash = coll.shard_key.shard_hash();
    let mut keys = Vec::with_capacity(points.len());
    for point in points {
        let [id] = point.as_slice() else {
            return Err(invalid(format!(
                "{what}: each split point is one value, the _id of a document"
            )));
        };
        if let Expr::Call { name, args } = id
            && name.eq_ignore_ascii_case("hash_bucket")
        {
            keys.push(hash_bucket_key(
                coll.database_id,
                coll.id,
                hash,
                args,
                params,
            )?);
            continue;
        }
        let id = constant(what, id, params)?;
        let key = rustegon_doc::keyspace::document_key(coll.database_id, coll.id, hash, &id)
            .map_err(|e| invalid(format!("{what}: {e}")))?;
        keys.push(key);
    }
    keys.sort();
    keys.dedup();
    Ok(keys)
}

/// The split point of `SPLIT AT (hash_bucket(n))` (PD-575 (a), PD-600): the start of `hash16`
/// bucket `n` (0…65535) of the collection's document family, `… 'D' ‖ n (u16 BE)`, a valid
/// split of a hashed collection (`keyspace::is_valid_split_in`). DDL only: no expression
/// evaluates `hash_bucket` elsewhere.
fn hash_bucket_key(
    db_id: u32,
    coll_id: u32,
    hash: ShardHash,
    args: &[Expr],
    params: &Params,
) -> Result<Vec<u8>, Error> {
    if hash != ShardHash::Hashed {
        // A range-sharded key has no buckets; `rustegon import --presplit` falls back to `_id`
        // quantiles on this reason.
        return Err(invalid(
            "SPLIT AT hash_bucket(n) needs a hashed collection; split a range-sharded one at _id values",
        )
        .with_detail("reason", "not_hashed"));
    }
    let bad = || invalid("SPLIT AT: hash_bucket takes one integer constant from 0 to 65535");
    let [n] = args else { return Err(bad()) };
    let Value::Int64(n) = constant("hash_bucket", n, params)? else {
        return Err(bad());
    };
    let n = u16::try_from(n).map_err(|_| bad())?;
    let mut key = family_prefix(db_id, coll_id, Family::Document);
    key.extend_from_slice(&n.to_be_bytes());
    Ok(key)
}

/// `CREATE COLLECTION … WITH (shard_key = hashed(_id) | range(_id))` (FR-SHD-002, PD-601):
/// immutable after creation; documents are keyed by `_id`, so `_id` is the only shard field.
fn shard_key(e: &Expr) -> Result<ShardKey, Error> {
    let bad = || invalid("shard_key: expected hashed(_id) or range(_id)");
    let Expr::Call { name, args } = e else {
        return Err(bad());
    };
    let strategy = match name.to_ascii_lowercase().as_str() {
        "hashed" => ShardStrategy::Hashed,
        "range" => ShardStrategy::Range,
        _ => return Err(bad()),
    };
    match args.as_slice() {
        [Expr::Path { path }] if *path == Path::fields(["_id"]) => Ok(ShardKey {
            strategy,
            fields: vec!["_id".to_owned()],
        }),
        _ => Err(bad()),
    }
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

    use rustegon_common::ErrorCode;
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

    fn single_node() -> (tempfile::TempDir, EmbeddedDb) {
        use std::sync::Arc;

        use rustegon_sim_api::{FileSystem, OsRng, StdFileSystem, SystemClock};

        let dir = tempfile::tempdir().unwrap();
        let fs: Arc<dyn FileSystem> = Arc::new(StdFileSystem);
        let db = EmbeddedDb::open(
            fs,
            dir.path(),
            Arc::new(SystemClock::new()),
            Arc::new(OsRng),
        )
        .unwrap();
        db.query("shop", "CREATE DATABASE shop", &Params::new())
            .unwrap();
        (dir, db)
    }

    fn reason(e: &Error) -> Option<&str> {
        e.details().get("reason").map(String::as_str)
    }

    /// `CREATE COLLECTION … WITH (shard_key = hashed(_id) | range(_id))` (FR-SHD-002, PD-601):
    /// the strategy is recorded; any other shard key is `RGN-1001`.
    #[test]
    fn fr_shd_002_create_collection_takes_a_hashed_or_range_shard_key() {
        let (_dir, db) = single_node();
        let p = Params::new();
        for (name, with, strategy) in [
            ("h", "", ShardStrategy::Hashed),
            (
                "h2",
                " WITH (shard_key = hashed(_id))",
                ShardStrategy::Hashed,
            ),
            (
                "r",
                " WITH (SHARD_KEY = range(_id), ttl = true)",
                ShardStrategy::Range,
            ),
        ] {
            db.query(
                "shop",
                format!("CREATE COLLECTION shop.{name}{with}").as_str(),
                &p,
            )
            .unwrap();
            let c = db.collection("shop", name).unwrap().unwrap();
            assert_eq!(c.shard_key.strategy, strategy, "{name}");
            assert_eq!(c.shard_key.fields, ["_id"]);
        }
        for bad in [
            "shard_key = range(sku)",
            "shard_key = 'range'",
            "shard_key = ranged(_id)",
            "shard_key = range(_id, sku)",
            "shard_key = range(_id), shard_key = hashed(_id)",
        ] {
            let e = db
                .query(
                    "shop",
                    format!("CREATE COLLECTION shop.x WITH ({bad})").as_str(),
                    &p,
                )
                .unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad}: {e}");
            assert!(db.collection("shop", "x").unwrap().is_none(), "{bad}");
        }
    }

    /// `SPLIT AT (hash_bucket(n))` (PD-575 (a), PD-600): bucket `n` maps to the start of its
    /// `hash16` bucket, a valid split of a hashed collection; a range-sharded collection, an `n`
    /// outside 0…65535 or not an integer, and a call of the wrong arity are `RGN-1001` before
    /// anything is recorded; a valid point reaches the cluster check (`RGN-2009 single_node`).
    #[test]
    fn tc_shd_006_hash_bucket_split_points_and_their_refusals() {
        let key = hash_bucket_key(
            7,
            9,
            ShardHash::Hashed,
            &[Expr::Literal(rustegon_query::ast::Literal::Int(16384))],
            &Params::new(),
        )
        .unwrap();
        let mut want = family_prefix(7, 9, Family::Document);
        want.extend_from_slice(&[0x40, 0x00]);
        assert_eq!(key, want);
        assert!(rustegon_doc::keyspace::is_valid_split_in(
            &key,
            ShardHash::Hashed
        ));

        let (_dir, db) = single_node();
        let p = Params::new();
        db.query("shop", "CREATE COLLECTION shop.h", &p).unwrap();
        db.query(
            "shop",
            "CREATE COLLECTION shop.r WITH (shard_key = range(_id))",
            &p,
        )
        .unwrap();
        let run = |sql: &str| db.query("shop", sql, &p).unwrap_err();
        let e = run("ALTER COLLECTION shop.r SPLIT AT (hash_bucket(1))");
        assert_eq!(e.code(), ErrorCode::InvalidArgument, "{e}");
        assert_eq!(reason(&e), Some("not_hashed"), "{e}");
        for bad in [
            "hash_bucket(65536)",
            "hash_bucket(-1)",
            "hash_bucket('a')",
            "hash_bucket(1.5)",
            "hash_bucket()",
            "hash_bucket(1, 2)",
        ] {
            let e = run(&format!("ALTER COLLECTION shop.h SPLIT AT (1), ({bad})"));
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad}: {e}");
            assert_eq!(reason(&e), None, "{bad}: {e}");
        }
        for ok in [
            "(hash_bucket(0))",
            "(HASH_BUCKET(65535)), (7)",
            "(hash_bucket($1))",
        ] {
            let params = Params::positional(vec![Value::Int64(32768)]);
            let e = db
                .query(
                    "shop",
                    format!("ALTER COLLECTION shop.h SPLIT AT {ok}").as_str(),
                    &params,
                )
                .unwrap_err();
            assert_eq!(e.code(), ErrorCode::PreconditionFailed, "{ok}: {e}");
            assert_eq!(reason(&e), Some("single_node"), "{ok}: {e}");
        }
    }

    /// `ALTER COLLECTION … UNSPLIT AT` (PD-592) takes the points of `SPLIT AT` and refuses the
    /// same malformed ones (`RGN-1001`) before the cluster check; a valid point outside
    /// cluster mode is `RGN-2009 single_node`. The merge it enables is tested in cluster mode
    /// (`pd_592_requested_split_point_is_never_merged_until_removed`).
    #[test]
    fn pd_592_unsplit_at_takes_the_points_of_split_at() {
        let (_dir, db) = single_node();
        let p = Params::new();
        db.query("shop", "CREATE COLLECTION shop.h", &p).unwrap();
        db.query(
            "shop",
            "CREATE COLLECTION shop.r WITH (shard_key = range(_id))",
            &p,
        )
        .unwrap();
        let run = |sql: &str| db.query("shop", sql, &p).unwrap_err();
        let e = run("ALTER COLLECTION shop.r UNSPLIT AT (hash_bucket(1))");
        assert_eq!(e.code(), ErrorCode::InvalidArgument, "{e}");
        assert_eq!(reason(&e), Some("not_hashed"), "{e}");
        for bad in ["(1, 2)", "(hash_bucket(65536))", "(1), (hash_bucket(-1))"] {
            let e = run(&format!("ALTER COLLECTION shop.h UNSPLIT AT {bad}"));
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad}: {e}");
        }
        let e = run("ALTER COLLECTION shop.h UNSPLIT AT (1, 2)");
        assert!(e.to_string().contains("UNSPLIT AT"), "{e}");
        let e = run("ALTER COLLECTION shop.nope UNSPLIT AT (1)");
        assert_eq!(e.code(), ErrorCode::InvalidArgument, "{e}");
        for ok in [
            "shop.h UNSPLIT AT (1), (hash_bucket(7))",
            "shop.r UNSPLIT AT ('a')",
        ] {
            let e = run(&format!("ALTER COLLECTION {ok}"));
            assert_eq!(e.code(), ErrorCode::PreconditionFailed, "{ok}: {e}");
            assert_eq!(reason(&e), Some("single_node"), "{ok}: {e}");
        }
    }
}
