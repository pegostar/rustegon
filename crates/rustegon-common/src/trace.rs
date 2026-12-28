// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The trace id of the request a thread works for (NFR-OBS-001).
//!
//! The engine is synchronous and knows nothing of requests: the server sets the id around the
//! engine call ([`scope`]), the log layer adds it to the lines that name none, and the request
//! to another node carries it on ([`current`]). A thread started inside a scope does not
//! inherit it: whoever starts one passes it on.

use std::cell::Cell;

/// A W3C trace id.
pub type TraceBytes = [u8; 16];

thread_local! {
    static CURRENT: Cell<Option<TraceBytes>> = const { Cell::new(None) };
}

/// The trace id this thread works for, `None` outside a request.
#[must_use]
pub fn current() -> Option<TraceBytes> {
    CURRENT.get()
}

/// Runs `work` for the request with trace id `trace`; the thread's previous one comes back
/// afterwards, also when `work` panics (blocking threads are reused).
pub fn scope<T>(trace: Option<TraceBytes>, work: impl FnOnce() -> T) -> T {
    struct Restore(Option<TraceBytes>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT.set(self.0);
        }
    }
    let _restore = Restore(CURRENT.replace(trace));
    work()
}

/// `trace` as 32 lowercase hex digits.
#[must_use]
pub fn hex(trace: &TraceBytes) -> String {
    use std::fmt::Write as _;
    trace.iter().fold(String::with_capacity(32), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfr_obs_001_a_scope_ends_with_its_work_even_by_panic() {
        assert_eq!(current(), None);
        scope(Some([1; 16]), || {
            assert_eq!(current(), Some([1; 16]));
            scope(None, || assert_eq!(current(), None));
            let died = std::panic::catch_unwind(|| scope(Some([2; 16]), || panic!("work")));
            assert!(died.is_err());
            assert_eq!(current(), Some([1; 16]));
        });
        assert_eq!(current(), None);
        assert_eq!(hex(&[0xAB; 16]), "ab".repeat(16));
    }
}
