// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cross-cluster replication, active-passive (ADR-049; FR-MDC-004, PD-771): the target side's
//! job and its client of the source.
//!
//! A stream is one durable leased job of kind [`XDC_JOB_KIND`] on the target cluster
//! ([`XdcStreamHandler`]). The job runs **steps**: it pulls from the source
//! (`XdcService.PullChanges` over TLS verified against the stream's stored CA, authenticated
//! by the stream's API key) every changed key of the source database in `(F, R]`, page by page
//! at one `R`, and applies the whole step with its new frontier `R` in one target transaction
//! (`EmbeddedDb::xdc_apply_step`). A step too large for one transaction is pulled again with
//! `R` halved (point 3). The first step is the bootstrap: every document at `R0`, page by page,
//! each page in its own transaction (no cut until it is done, point 5). The step order, the
//! frontier and the bootstrap position live in the stream record, so a job adopted by another
//! node after a death continues from them.

mod client;
mod job;

pub use client::{SourceClient, source_error};
pub use job::{
    XDC_JOB_KIND, XDC_POLL_INTERVAL, XDC_STEP_MAX_BYTES, XDC_STEP_MAX_KEYS, XdcLag,
    XdcStreamHandler,
};
