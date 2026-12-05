// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Change streams (FR-CDC-001…004, data-model.md §9, PD-311): a position, a scope and a filter,
//! advanced one resolved window at a time over a [`ChangeSource`].
//!
//! Each [`ChangeStream::poll`] asks the source for a resolved timestamp R, then for the
//! changes after the stream's position up to R in `(commitTs, key)` order, and ends with
//! `Resolved(R)`. Because R is closed when it is handed out, the window `(position, R]` never
//! changes afterwards, which gives every guarantee of §9 by construction:
//! - **nothing uncommitted**: the source reads committed versions only;
//! - **exactly once after dedup**, and in fact without duplicates when resuming from the
//!   token of the last item: the next window starts strictly after it;
//! - **per-key order** (and global `(commitTs, key)` order inside a window);
//! - **no event at or below a resolved timestamp after it**: the next window starts above it.
//!
//! A backlog larger than `max` events is delivered over several polls; each such poll ends
//! with `Resolved(just below the last event's commitTs)` when that is new, so checkpoints keep
//! coming during a catch-up too.

use rustegon_common::Error;
use rustegon_mvcc::{Timestamp, just_below};

use crate::{
    event::{ChangeEvent, StreamItem},
    position::Position,
};

/// What a stream watches (FR-CDC-001).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Every collection of every database.
    Cluster,
    /// Every collection of one database.
    Database(String),
    /// One collection: `(database, collection)`.
    Collection(String, String),
}

/// One read of a window from a [`ChangeSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowRequest<'a> {
    /// What to read.
    pub scope: &'a Scope,
    /// RGQL predicate over the event document (data-model.md §9, both images present), if any.
    pub filter: Option<&'a str>,
    /// Only changes after this position.
    pub after: &'a Position,
    /// Only changes at or below this (resolved) timestamp.
    pub upto: Timestamp,
    /// At most this many events (the smallest by `(commitTs, key)`).
    pub max: usize,
}

/// Where change streams read from: the node-local engine (`rustegon-engine`).
pub trait ChangeSource: Send + Sync {
    /// A resolved timestamp: no commit at or below it can happen any more and every one is
    /// applied and durable (`TxnCoordinator::resolved_timestamp`).
    ///
    /// # Errors
    /// `RGN-3001` on a node that does not lead the range; storage errors.
    fn resolved(&self) -> Result<Timestamp, Error>;

    /// The matching changes of `req` in `(commitTs, key)` order.
    ///
    /// # Errors
    /// `RGN-1032` when the window starts below the retained history; `RGN-1030` for an
    /// unknown scope; filter evaluation and storage errors.
    fn window(&self, req: &WindowRequest<'_>) -> Result<Vec<ChangeEvent>, Error>;
}

/// A change stream's state (module docs).
#[derive(Debug, Clone)]
pub struct ChangeStream {
    scope: Scope,
    filter: Option<String>,
    position: Position,
    /// Last resolved timestamp handed out (or the resolved start position).
    resolved: Option<Timestamp>,
}

impl ChangeStream {
    /// A stream of `scope` starting after `position`.
    #[must_use]
    pub fn new(scope: Scope, filter: Option<String>, position: Position) -> Self {
        let resolved = position.key.is_none().then_some(position.ts);
        Self {
            scope,
            filter,
            position,
            resolved,
        }
    }

    /// The position after the last item handed out.
    #[must_use]
    pub fn position(&self) -> &Position {
        &self.position
    }

    /// The scope.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// The next items (module docs): at most `max` events (at least 1 is used), then a
    /// resolved event when one is new.
    ///
    /// # Errors
    /// The source's errors; the position is unchanged then.
    pub fn poll(&mut self, src: &dyn ChangeSource, max: usize) -> Result<Vec<StreamItem>, Error> {
        let max = max.max(1);
        let upto = src.resolved()?;
        let mut items = Vec::new();
        if upto > self.position.lower_bound() {
            let events = src.window(&WindowRequest {
                scope: &self.scope,
                filter: self.filter.as_deref(),
                after: &self.position,
                upto,
                max,
            })?;
            let full = events.len() >= max;
            if let Some(last) = events.last() {
                self.position = last.position();
            }
            items.extend(events.into_iter().map(StreamItem::Change));
            let done = if full {
                // More may follow at the last event's timestamp: resolve only below it.
                just_below(self.position.ts)
            } else {
                self.position = Position::resolved(upto);
                upto
            };
            if self.resolved.is_none_or(|r| done > r) {
                self.resolved = Some(done);
                items.push(StreamItem::Resolved {
                    ts: done,
                    position: self.position.clone(),
                });
            }
        } else if let Some(r) = self.resolved {
            // Nothing new can be resolved yet: repeat the checkpoint (a heartbeat).
            items.push(StreamItem::Resolved {
                ts: r,
                position: self.position.clone(),
            });
        }
        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::sync::Mutex;

    use rustegon_doc::{Document, Value};

    use super::*;

    /// A source over a fixed list of `(ts, key)` changes with a settable resolved timestamp.
    struct Fake {
        resolved: Mutex<u64>,
        changes: Vec<(u64, u8)>,
    }

    impl ChangeSource for Fake {
        fn resolved(&self) -> Result<Timestamp, Error> {
            Ok(Timestamp::new(*self.resolved.lock().unwrap(), 0))
        }

        fn window(&self, req: &WindowRequest<'_>) -> Result<Vec<ChangeEvent>, Error> {
            let mut out: Vec<ChangeEvent> = self
                .changes
                .iter()
                .filter(|(t, k)| {
                    let ts = Timestamp::new(*t, 0);
                    ts <= req.upto && req.after.precedes(ts, &[*k])
                })
                .map(|(t, k)| {
                    let mut d = Document::new();
                    d.insert("_id", Value::Int64(i64::from(*k)));
                    ChangeEvent::derive(("db", "c"), vec![*k], Timestamp::new(*t, 0), None, Some(d))
                        .unwrap()
                })
                .collect();
            out.sort_by(|a, b| (a.commit_ts, &a.key).cmp(&(b.commit_ts, &b.key)));
            out.truncate(req.max);
            Ok(out)
        }
    }

    fn summary(items: &[StreamItem]) -> Vec<(char, u64, u8)> {
        items
            .iter()
            .map(|i| match i {
                StreamItem::Change(e) => ('c', e.commit_ts.wall, e.key[0]),
                StreamItem::Resolved { ts, .. } => ('r', ts.wall, 0),
            })
            .collect()
    }

    #[test]
    fn tc_cdc_004_windows_end_with_resolved_and_backlogs_resolve_below_the_last_event() {
        let src = Fake {
            resolved: Mutex::new(10),
            changes: vec![(3, 2), (3, 1), (5, 1), (5, 2), (12, 9)],
        };
        let mut s = ChangeStream::new(Scope::Cluster, None, Position::resolved(Timestamp::MIN));
        // A backlog of 4 in windows of 3: the third event shares ts 5 with the fourth.
        let a = s.poll(&src, 3).unwrap();
        assert_eq!(
            summary(&a),
            vec![('c', 3, 1), ('c', 3, 2), ('c', 5, 1), ('r', 4, 0)]
        );
        let b = s.poll(&src, 3).unwrap();
        assert_eq!(summary(&b), vec![('c', 5, 2), ('r', 10, 0)]);
        // Nothing new: the checkpoint repeats.
        assert_eq!(summary(&s.poll(&src, 3).unwrap()), vec![('r', 10, 0)]);
        *src.resolved.lock().unwrap() = 20;
        assert_eq!(
            summary(&s.poll(&src, 3).unwrap()),
            vec![('c', 12, 9), ('r', 20, 0)]
        );
        // Resuming from any token delivered so far continues without gaps or duplicates.
        let all: Vec<StreamItem> = [a, b].concat();
        for (i, item) in all.iter().enumerate() {
            let mut r = ChangeStream::new(Scope::Cluster, None, item.position());
            *src.resolved.lock().unwrap() = 10;
            let rest = r.poll(&src, 100).unwrap();
            let expected: Vec<_> = summary(&all[i + 1..])
                .into_iter()
                .filter(|x| x.0 == 'c')
                .collect();
            let got: Vec<_> = summary(&rest).into_iter().filter(|x| x.0 == 'c').collect();
            assert_eq!(got, expected, "resumed after item {i}");
        }
    }
}
