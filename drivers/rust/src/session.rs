// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Causal-consistency sessions (rust-driver.md §6, consistency.md): a session remembers the largest
//! `rgn-causality-token` returned by the server and sends it with every operation run in it, so a
//! read observes the session's earlier writes even on another node.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use tonic::metadata::MetadataMap;

use crate::{
    error::{Error, Result},
    transport::CAUSALITY_TOKEN_HEADER,
};

/// A causal-consistency session; cheap to clone (clones share the token). No I/O.
#[derive(Clone, Debug)]
pub struct Session {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    causal: bool,
    token: Mutex<Option<String>>,
    closed: AtomicBool,
}

impl Session {
    pub(crate) fn new(causal: bool) -> Self {
        Self {
            inner: Arc::new(Inner {
                causal,
                token: Mutex::new(None),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// The largest causality token seen, if any (PD-768).
    #[must_use]
    pub fn causality_token(&self) -> Option<String> {
        self.inner.token.lock().map_or(None, |t| t.clone())
    }

    /// Whether the session sends its token (causal consistency).
    #[must_use]
    pub fn is_causal(&self) -> bool {
        self.inner.causal
    }

    /// Closes the session; later operations in it fail with [`Error::InvalidState`]. Idempotent.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
    }

    pub(crate) fn token_to_send(&self) -> Result<Option<String>> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(Error::closed("the session"));
        }
        Ok(if self.inner.causal {
            self.causality_token()
        } else {
            None
        })
    }

    pub(crate) fn observe(&self, md: &MetadataMap) {
        if let Some(v) = md.get(CAUSALITY_TOKEN_HEADER).and_then(|v| v.to_str().ok())
            && !v.is_empty()
            && let Ok(mut t) = self.inner.token.lock()
            && newer_token(v, t.as_deref())
        {
            *t = Some(v.to_owned());
        }
    }
}

/// A causality token `1.<wall_ns>.<logical>` as `(wall, logical)`.
fn parse_token(token: &str) -> Option<(u64, u64)> {
    let mut parts = token.split('.');
    let (Some("1"), Some(wall), Some(logical), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    Some((wall.parse().ok()?, logical.parse().ok()?))
}

/// Whether `token` is above `current` (PD-768): a session keeps the largest token it saw, so an
/// older answer arriving last does not move it back. A token that does not parse replaces only
/// another that does not.
pub(crate) fn newer_token(token: &str, current: Option<&str>) -> bool {
    let Some(current) = current else {
        return true;
    };
    match (parse_token(token), parse_token(current)) {
        (_, None) => true,
        (Some(a), Some(b)) => a > b,
        (None, Some(_)) => false,
    }
}
