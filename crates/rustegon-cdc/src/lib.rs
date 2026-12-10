// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Change data capture (M8a; FR-CDC-001…005, data-model.md §9, PD-311): change events derived
//! from committed MVCC versions, resume tokens, resolved-timestamp change streams and durable
//! data subscriptions.
//!
//! This crate holds the formats and the state machines; it reads data only through the
//! [`ChangeSource`] trait, which `rustegon-engine` implements over its replica (single node or
//! Raft) and transaction coordinator. The server serves both over gRPC.

pub mod event;
pub mod position;
pub mod stream;
pub mod subscription;

pub use event::{
    ChangeEvent, Op, Reason, StreamItem, UpdateDescription, commit_ts_text, resolved_document,
};
pub use position::{Position, RESUME_TOKEN_FORMAT};
pub use stream::{ChangeSource, ChangeStream, Scope, WindowRequest};
