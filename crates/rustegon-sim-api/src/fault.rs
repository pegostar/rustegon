// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Named fault points (PD-446 (a), PD-490): places in production code where a simulation may
//! stop a node, by name and hit count, to explore what a crash at exactly that point leaves
//! behind (TC-TXN-004 asks for at least 30 such points across the commit protocol).
//!
//! A call site writes `fault_point!("cluster.apply.after_write", node)` and acts on the
//! returned [`FaultAction`]; with no hook installed the macro is one relaxed atomic load and
//! returns [`FaultAction::Continue`], so production builds pay nothing measurable and behave
//! exactly as without the point.
//!
//! The hook is per thread ([`install`]): the simulator runs every node on one thread, and
//! tests running in parallel threads of one process never see each other's hooks. A point hit
//! on another thread (none in the simulator) is never reported.
//!
//! Names are `crate.area.moment` in lower case; every crate that places points lists them in a
//! `FAULT_POINTS` constant, so a harness can enumerate them and a test can check that each one
//! is reachable.

use std::{
    cell::RefCell,
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
};

/// What the code at a fault point does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultAction {
    /// Go on as if the point were not there.
    Continue,
    /// The node dies here: the call site stops its work and returns the error the failure of
    /// its next I/O would produce, and the hook has already made that I/O fail (the harness
    /// then power-cuts and restarts the node).
    Crash,
}

impl FaultAction {
    /// Whether the node dies at this point.
    #[must_use]
    pub fn is_crash(self) -> bool {
        self == Self::Crash
    }
}

/// Decides what happens at each hit of a fault point.
pub trait FaultHook {
    /// Called at every hit of `point` on node `node` (0 when the call site has no node).
    fn hit(&self, point: &'static str, node: u64) -> FaultAction;
}

/// Hooks installed on any thread: the fast path skips the thread-local lookup when zero.
static INSTALLED: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static HOOK: RefCell<Option<Rc<dyn FaultHook>>> = const { RefCell::new(None) };
}

/// Uninstalls the hook of [`install`] when dropped, restoring the one it replaced.
#[must_use = "the hook is uninstalled when the guard is dropped"]
pub struct FaultGuard {
    previous: Option<Rc<dyn FaultHook>>,
}

impl Drop for FaultGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        HOOK.with(|h| *h.borrow_mut() = previous);
        INSTALLED.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Installs `hook` for the fault points hit on this thread until the guard is dropped.
pub fn install(hook: Rc<dyn FaultHook>) -> FaultGuard {
    INSTALLED.fetch_add(1, Ordering::Relaxed);
    let previous = HOOK.with(|h| h.borrow_mut().replace(hook));
    FaultGuard { previous }
}

/// A hit of fault point `point` on node `node`; use [`crate::fault_point!`].
#[inline]
#[must_use]
pub fn hit(point: &'static str, node: u64) -> FaultAction {
    if INSTALLED.load(Ordering::Relaxed) == 0 {
        return FaultAction::Continue;
    }
    hit_installed(point, node)
}

#[cold]
fn hit_installed(point: &'static str, node: u64) -> FaultAction {
    // Cloned out of the cell first: the hook may hit a point itself (re-entrance).
    let hook = HOOK.with(|h| h.borrow().clone());
    hook.map_or(FaultAction::Continue, |hook| hook.hit(point, node))
}

/// A named fault point (module docs): `fault_point!("name")` or `fault_point!("name", node)`;
/// evaluates to a [`FaultAction`].
#[macro_export]
macro_rules! fault_point {
    ($name:expr) => {
        $crate::fault::hit($name, 0)
    };
    ($name:expr, $node:expr) => {
        $crate::fault::hit($name, $node)
    };
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::cell::Cell;

    use super::*;

    /// Crashes at the `k`-th hit of `point`, counting every hit.
    struct KthHit {
        point: &'static str,
        k: u64,
        hits: Cell<u64>,
        seen: RefCell<Vec<(&'static str, u64)>>,
    }

    impl FaultHook for KthHit {
        fn hit(&self, point: &'static str, node: u64) -> FaultAction {
            self.seen.borrow_mut().push((point, node));
            if point != self.point {
                return FaultAction::Continue;
            }
            self.hits.set(self.hits.get() + 1);
            if self.hits.get() == self.k {
                FaultAction::Crash
            } else {
                FaultAction::Continue
            }
        }
    }

    fn kth(point: &'static str, k: u64) -> Rc<KthHit> {
        Rc::new(KthHit {
            point,
            k,
            hits: Cell::new(0),
            seen: RefCell::new(Vec::new()),
        })
    }

    #[test]
    fn tc_txn_004_fault_point_without_hook_continues() {
        for _ in 0..3 {
            assert_eq!(crate::fault_point!("test.none"), FaultAction::Continue);
            assert!(!crate::fault_point!("test.none", 7).is_crash());
        }
    }

    #[test]
    fn tc_txn_004_fault_point_crashes_at_kth_hit_only() {
        let hook = kth("test.a", 3);
        let guard = install(hook.clone());
        let actions: Vec<_> = (0..5).map(|_| crate::fault_point!("test.a", 2)).collect();
        assert_eq!(
            actions,
            [
                FaultAction::Continue,
                FaultAction::Continue,
                FaultAction::Crash,
                FaultAction::Continue,
                FaultAction::Continue
            ]
        );
        assert_eq!(crate::fault_point!("test.b"), FaultAction::Continue);
        drop(guard);
        // Uninstalled: no more hits recorded.
        assert_eq!(crate::fault_point!("test.a"), FaultAction::Continue);
        assert_eq!(hook.seen.borrow().len(), 6);
        assert_eq!(hook.seen.borrow()[5], ("test.b", 0));
    }

    #[test]
    fn tc_txn_004_fault_hook_is_per_thread_and_nested_guards_restore() {
        let outer = kth("test.x", 1);
        let _outer_guard = install(outer.clone());
        {
            let inner = kth("test.x", 2);
            let _inner_guard = install(inner.clone());
            assert_eq!(crate::fault_point!("test.x"), FaultAction::Continue);
            assert_eq!(crate::fault_point!("test.x"), FaultAction::Crash);
            assert!(outer.seen.borrow().is_empty());
        }
        // Another thread has no hook.
        let other = std::thread::spawn(|| crate::fault_point!("test.x"))
            .join()
            .unwrap();
        assert_eq!(other, FaultAction::Continue);
        assert_eq!(crate::fault_point!("test.x"), FaultAction::Crash);
        assert_eq!(outer.seen.borrow().len(), 1);
    }
}
