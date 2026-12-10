// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Binding of the document counter and revision statements (query-language.md §6.1;
//! data-model §10, §11; PD-282, PD-283). They are not planned: the engine runs them through
//! its counter and revision API, so binding only resolves the names and evaluates the operands,
//! which must be constant (literals or parameters).

use rustegon_common::Error;
use rustegon_doc::Value;

use super::ExprBinder;
use crate::{
    ast::{Expr, QualifiedName, Statement},
    error::type_error,
    params::Params,
    plan::rewrite::fold_constant,
};

/// The collection a document operation addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocTarget {
    /// Database (the session database when the statement names none).
    pub database: String,
    /// Collection.
    pub collection: String,
}

/// A bound counter or revision statement.
#[derive(Debug, Clone, PartialEq)]
pub enum DocOp {
    /// `INCREMENT COUNTER`.
    IncrementCounter {
        /// Collection.
        target: DocTarget,
        /// Document id.
        id: Value,
        /// Counter name.
        name: String,
        /// Delta.
        delta: i64,
    },
    /// `DELETE COUNTER` (PD-320).
    DeleteCounter {
        /// Collection.
        target: DocTarget,
        /// Document id.
        id: Value,
        /// Counter name.
        name: String,
    },
    /// `GET COUNTERS` (empty `names`: every counter).
    GetCounters {
        /// Collection.
        target: DocTarget,
        /// Document id.
        id: Value,
        /// Counter names.
        names: Vec<String>,
    },
    /// `GET REVISIONS`.
    GetRevisions {
        /// Collection.
        target: DocTarget,
        /// Document id.
        id: Value,
        /// Maximum revisions.
        limit: Option<usize>,
    },
    /// `GET REVISION … AT`.
    GetRevision {
        /// Collection.
        target: DocTarget,
        /// Document id.
        id: Value,
        /// The revision's `_rev`.
        rev: String,
    },
    /// `REVERT … TO`.
    Revert {
        /// Collection.
        target: DocTarget,
        /// Document id.
        id: Value,
        /// The revision's `_rev`.
        rev: String,
    },
    /// `LIST DELETED REVISIONS`.
    ListDeletedRevisions {
        /// Collection.
        target: DocTarget,
    },
}

/// Binds `stmt` if it is a counter or revision statement; `None` for any other statement.
///
/// # Errors
/// `RGN-1011` when an operand is not a constant of the expected type (id: any value but
/// `null`; delta and `LIMIT`: an integer, `LIMIT` ≥ 0; revision: a string).
#[must_use]
pub fn bind_doc_op(
    stmt: &Statement,
    session_db: &str,
    params: &Params,
) -> Option<Result<DocOp, Error>> {
    let c = Consts { params };
    let target = |q: &QualifiedName| DocTarget {
        database: q.database.clone().unwrap_or_else(|| session_db.to_owned()),
        collection: q.name.clone(),
    };
    let op = || -> Result<Option<DocOp>, Error> {
        Ok(Some(match stmt {
            Statement::IncrementCounter {
                counter,
                collection,
                id,
                by,
            } => DocOp::IncrementCounter {
                target: target(collection),
                id: c.id(id)?,
                name: counter.clone(),
                delta: c.int(by, "BY")?,
            },
            Statement::DeleteCounter {
                counter,
                collection,
                id,
            } => DocOp::DeleteCounter {
                target: target(collection),
                id: c.id(id)?,
                name: counter.clone(),
            },
            Statement::GetCounters {
                names,
                collection,
                id,
            } => DocOp::GetCounters {
                target: target(collection),
                id: c.id(id)?,
                names: names.clone(),
            },
            Statement::GetRevisions {
                collection,
                id,
                limit,
            } => DocOp::GetRevisions {
                target: target(collection),
                id: c.id(id)?,
                limit: limit
                    .as_ref()
                    .map(|l| {
                        usize::try_from(c.int(l, "LIMIT")?)
                            .map_err(|_| type_error("LIMIT must not be negative"))
                    })
                    .transpose()?,
            },
            Statement::GetRevision { collection, id, at } => DocOp::GetRevision {
                target: target(collection),
                id: c.id(id)?,
                rev: c.string(at, "AT")?,
            },
            Statement::Revert { collection, id, to } => DocOp::Revert {
                target: target(collection),
                id: c.id(id)?,
                rev: c.string(to, "TO")?,
            },
            Statement::ListDeletedRevisions { collection } => DocOp::ListDeletedRevisions {
                target: target(collection),
            },
            _ => return Ok(None),
        }))
    };
    op().transpose()
}

/// Constant evaluation of operands.
struct Consts<'p> {
    params: &'p Params,
}

impl Consts<'_> {
    fn value(&self, e: &Expr, what: &str) -> Result<Value, Error> {
        let mut eb = ExprBinder::new(self.params, None);
        fold_constant(eb.bind(e)?)
            .ok_or_else(|| type_error(format!("{what} must be a literal or a parameter")))
    }

    fn id(&self, e: &Expr) -> Result<Value, Error> {
        match self.value(e, "_id")? {
            Value::Null => Err(type_error("_id must not be null")),
            v => Ok(v),
        }
    }

    fn int(&self, e: &Expr, what: &str) -> Result<i64, Error> {
        match self.value(e, what)? {
            Value::Int64(n) => Ok(n),
            _ => Err(type_error(format!("{what} must be an integer"))),
        }
    }

    fn string(&self, e: &Expr, what: &str) -> Result<String, Error> {
        match self.value(e, what)? {
            Value::String(s) => Ok(s),
            _ => Err(type_error(format!("{what} must be a string (a _rev)"))),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use rustegon_common::ErrorCode;

    use super::*;
    use crate::parse_statement;

    fn bind(text: &str, params: &Params) -> Result<DocOp, Error> {
        let stmt = parse_statement(text).unwrap();
        bind_doc_op(&stmt, "shop", params).unwrap()
    }

    fn target(database: &str) -> DocTarget {
        DocTarget {
            database: database.to_owned(),
            collection: "products".to_owned(),
        }
    }

    #[test]
    fn fr_cnt_001_increment_binds_constants_and_session_database() {
        let op = bind(
            "INCREMENT COUNTER views ON products WHERE _id = 'p1' BY -2",
            &Params::new(),
        )
        .unwrap();
        assert_eq!(
            op,
            DocOp::IncrementCounter {
                target: target("shop"),
                id: Value::String("p1".into()),
                name: "views".into(),
                delta: -2,
            }
        );
        let mut params = Params::new();
        params.set("id", Value::Int64(7));
        params.set("d", Value::Int64(3));
        let op = bind(
            "INCREMENT COUNTER `a b` ON other.products WHERE _id = $id BY $d",
            &params,
        )
        .unwrap();
        assert_eq!(
            op,
            DocOp::IncrementCounter {
                target: target("other"),
                id: Value::Int64(7),
                name: "a b".into(),
                delta: 3,
            }
        );
    }

    #[test]
    fn fr_cnt_001_bad_operands_are_type_errors() {
        for text in [
            "INCREMENT COUNTER v ON products WHERE _id = 'p1' BY 1.5",
            "INCREMENT COUNTER v ON products WHERE _id = 'p1' BY 'x'",
            "INCREMENT COUNTER v ON products WHERE _id = null BY 1",
            "INCREMENT COUNTER v ON products WHERE _id = price BY 1",
            "GET REVISIONS FROM products WHERE _id = 1 LIMIT -1",
            "GET REVISION FROM products WHERE _id = 1 AT 5",
            "REVERT products WHERE _id = 1 TO null",
        ] {
            let e = bind(text, &Params::new()).unwrap_err();
            assert_eq!(e.code(), ErrorCode::QueryTypeError, "{text}");
        }
    }

    #[test]
    fn fr_rev_002_revision_statements_bind() {
        let p = Params::new();
        assert_eq!(
            bind("GET COUNTERS FROM products WHERE _id = 1", &p).unwrap(),
            DocOp::GetCounters {
                target: target("shop"),
                id: Value::Int64(1),
                names: Vec::new(),
            }
        );
        assert_eq!(
            bind("GET REVISIONS FROM products WHERE _id = 1 LIMIT 2", &p).unwrap(),
            DocOp::GetRevisions {
                target: target("shop"),
                id: Value::Int64(1),
                limit: Some(2),
            }
        );
        assert_eq!(
            bind("REVERT products WHERE _id = 1 TO 'r1'", &p).unwrap(),
            DocOp::Revert {
                target: target("shop"),
                id: Value::Int64(1),
                rev: "r1".into(),
            }
        );
        assert_eq!(
            bind("LIST DELETED REVISIONS FROM products", &p).unwrap(),
            DocOp::ListDeletedRevisions {
                target: target("shop"),
            }
        );
        let other = parse_statement("FROM products").unwrap();
        assert!(bind_doc_op(&other, "shop", &p).is_none());
    }
}
