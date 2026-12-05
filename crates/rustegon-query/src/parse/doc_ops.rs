// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Document counter and revision statements (query-language.md §6.1; data-model §10, §11).
//! Each addresses one document by `WHERE _id = expr`: the engine API is keyed by id
//! (PD-282, PD-283), so no other predicate is accepted.

use super::{PResult, Parser, lexer::TokenKind};
use crate::ast::{Duration, Expr, QualifiedName, Statement};

/// `(DISABLED, MAX, MAX AGE, PURGE ON DELETE)` of `SET REVISIONS (…)`.
type RevisionItems = (bool, Option<Expr>, Option<Duration>, Option<Expr>);

impl Parser<'_> {
    /// `INCREMENT COUNTER name ON coll WHERE _id = id BY delta`.
    pub(super) fn increment(&mut self) -> PResult<Statement> {
        self.expect_kws(&["INCREMENT", "COUNTER"])?;
        let counter = self.ident()?;
        self.expect_kw("ON")?;
        let collection = self.qualified_name()?;
        let id = self.id_filter()?;
        self.expect_kw("BY")?;
        let by = self.expr()?;
        Ok(Statement::IncrementCounter {
            counter,
            collection,
            id,
            by,
        })
    }

    /// `DELETE COUNTER name ON coll WHERE _id = id` (PD-320).
    pub(super) fn delete_counter(&mut self) -> PResult<Statement> {
        self.expect_kws(&["DELETE", "COUNTER"])?;
        let counter = self.ident()?;
        self.expect_kw("ON")?;
        let collection = self.qualified_name()?;
        let id = self.id_filter()?;
        Ok(Statement::DeleteCounter {
            counter,
            collection,
            id,
        })
    }

    /// `GET COUNTERS [(name, …)] FROM …`, `GET REVISIONS FROM … [LIMIT n]`,
    /// `GET REVISION FROM … AT rev`.
    pub(super) fn get(&mut self) -> PResult<Statement> {
        self.expect_kw("GET")?;
        if self.eat_kw("COUNTERS") {
            let mut names = Vec::new();
            if self.eat(&TokenKind::LParen, "'('") {
                loop {
                    names.push(self.ident()?);
                    if !self.eat(&TokenKind::Comma, "','") {
                        break;
                    }
                }
                self.expect(&TokenKind::RParen, "')'")?;
            }
            let (collection, id) = self.source_and_id()?;
            return Ok(Statement::GetCounters {
                names,
                collection,
                id,
            });
        }
        if self.eat_kw("REVISIONS") {
            let (collection, id) = self.source_and_id()?;
            let limit = if self.eat_kw("LIMIT") {
                Some(self.expr()?)
            } else {
                None
            };
            return Ok(Statement::GetRevisions {
                collection,
                id,
                limit,
            });
        }
        self.expect_kw("REVISION")?;
        let (collection, id) = self.source_and_id()?;
        self.expect_kw("AT")?;
        let at = self.expr()?;
        Ok(Statement::GetRevision { collection, id, at })
    }

    /// `REVERT coll WHERE _id = id TO rev`.
    pub(super) fn revert(&mut self) -> PResult<Statement> {
        self.expect_kw("REVERT")?;
        let collection = self.qualified_name()?;
        let id = self.id_filter()?;
        self.expect_kw("TO")?;
        let to = self.expr()?;
        Ok(Statement::Revert { collection, id, to })
    }

    /// `LIST DELETED REVISIONS FROM coll`.
    pub(super) fn list(&mut self) -> PResult<Statement> {
        self.expect_kws(&["LIST", "DELETED", "REVISIONS", "FROM"])?;
        Ok(Statement::ListDeletedRevisions {
            collection: self.qualified_name()?,
        })
    }

    /// `( ENABLED | DISABLED | MAX n | MAX AGE d | PURGE ON DELETE b ) {, …}` after
    /// `SET REVISIONS`: any order, each item at most once (`ENABLED` / `DISABLED` share one).
    pub(super) fn revision_items(&mut self) -> PResult<RevisionItems> {
        let (mut enabled, mut max, mut max_age, mut purge) = (None, None, None, None);
        self.expect(&TokenKind::LParen, "'('")?;
        loop {
            let at = self.pos;
            let dup = if self.eat_kw("ENABLED") {
                enabled.replace(true).is_some()
            } else if self.eat_kw("DISABLED") {
                enabled.replace(false).is_some()
            } else if self.eat_kw("MAX") {
                if self.eat_kw("AGE") {
                    max_age.replace(self.duration()?).is_some()
                } else {
                    max.replace(self.expr()?).is_some()
                }
            } else if self.eat_kw("PURGE") {
                self.expect_kws(&["ON", "DELETE"])?;
                purge.replace(self.expr()?).is_some()
            } else {
                return Err(self.unexpected());
            };
            if dup {
                return Err(self.error_at(at, "revision item given twice"));
            }
            if !self.eat(&TokenKind::Comma, "','") {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "')'")?;
        Ok((enabled == Some(false), max, max_age, purge))
    }

    /// `FROM coll WHERE _id = id`.
    fn source_and_id(&mut self) -> PResult<(QualifiedName, Expr)> {
        self.expect_kw("FROM")?;
        let collection = self.qualified_name()?;
        Ok((collection, self.id_filter()?))
    }

    /// `WHERE _id = expr`.
    fn id_filter(&mut self) -> PResult<Expr> {
        self.expect_kw("WHERE")?;
        let at = self.pos;
        if self.ident()? != "_id" {
            return Err(self.error_at(at, "these statements address one document: WHERE _id = …"));
        }
        self.expect(&TokenKind::Eq, "'='")?;
        self.expr()
    }
}
