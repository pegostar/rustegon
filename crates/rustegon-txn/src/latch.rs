// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The range latch: `std`'s read-write lock with a wait that can end at a deadline (PD-797).
//!
//! `std` has no timed wait, and a waiter must not hold on past its request's deadline: a writer
//! keeps the latch while its proposal waits for a majority, which may never come. A lock from a
//! crate with timed waits (`parking_lot`) hands the lock over fairly, which cost two thirds of
//! the reads under concurrent writes when measured.
//!
//! **How it works.** A free latch is taken with `try_read` / `try_write` alone. Whoever finds it
//! taken puts its thread in the queue, tries again and parks; a guard that is dropped while
//! threads are queued empties the queue and unparks them, and they try again. **No lost
//! wake-up**: the waiter queues before its try and the guard reads the queue's length after its
//! release, both `SeqCst`: either the try sees the release, or the release sees the waiter; an
//! `unpark` before the `park` makes it return at once. **Writers are not starved** by a stream
//! of readers: a new reader queues when a writer waits, as with `std`. **Readers are not
//! starved** by a stream of writers: a reader that waited for one write to end no longer gives
//! way to the next.

use std::{
    ops::Drop,
    sync::{
        Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    thread::{self, Thread},
    time::Duration,
};

use rustegon_sim_api::Clock;

/// The latch (module docs). It guards no data of its own, so a panicking holder poisons nothing.
#[derive(Default)]
pub(crate) struct Latch {
    lock: RwLock<()>,
    /// Threads in `queue`, readable without its lock.
    queued: AtomicUsize,
    queue: Mutex<Vec<Thread>>,
    /// Writers waiting.
    writers: AtomicUsize,
    /// Writes ended.
    writes: AtomicUsize,
}

/// A shared or exclusive hold; dropping it releases the latch and wakes the waiters.
pub(crate) struct Held<'a, G> {
    // `Some` until dropped: the lock is released before the waiters are looked for.
    guard: Option<G>,
    latch: &'a Latch,
    write: bool,
}

/// Reads under the latch.
pub(crate) type Shared<'a> = Held<'a, RwLockReadGuard<'a, ()>>;
/// Evaluates and proposes a write under the latch.
pub(crate) type Exclusive<'a> = Held<'a, RwLockWriteGuard<'a, ()>>;

impl<G> Drop for Held<'_, G> {
    fn drop(&mut self) {
        if self.write {
            self.latch.writes.fetch_add(1, SeqCst);
        }
        drop(self.guard.take());
        self.latch.wake();
    }
}

/// Counts a waiter while it lives.
struct Waiting<'a>(&'a AtomicUsize);

impl<'a> Waiting<'a> {
    fn new(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, SeqCst);
        Self(count)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, SeqCst);
    }
}

fn free<G>(tried: Result<G, TryLockError<G>>) -> Option<G> {
    match tried {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

impl Latch {
    /// A shared hold; `None` when `until` (a clock and one of its monotonic instants) passes
    /// first.
    pub(crate) fn read(&self, until: Option<(&dyn Clock, Duration)>) -> Option<Shared<'_>> {
        let arrived = self.writes.load(SeqCst);
        let attempt = || {
            let my_turn = self.writers.load(SeqCst) == 0 || self.writes.load(SeqCst) != arrived;
            my_turn.then(|| free(self.lock.try_read())).flatten()
        };
        let guard = attempt().or_else(|| self.wait(until, attempt))?;
        Some(Held {
            guard: Some(guard),
            latch: self,
            write: false,
        })
    }

    /// An exclusive hold; `None` as for [`Latch::read`].
    pub(crate) fn write(&self, until: Option<(&dyn Clock, Duration)>) -> Option<Exclusive<'_>> {
        let attempt = || free(self.lock.try_write());
        let guard = attempt().or_else(|| {
            let _writer = Waiting::new(&self.writers);
            self.wait(until, attempt)
        });
        if guard.is_none() {
            // Readers that queued behind this writer need not wait any longer.
            self.wake();
        }
        Some(Held {
            guard: Some(guard?),
            latch: self,
            write: true,
        })
    }

    /// Unparks every queued thread; called after each release.
    fn wake(&self) {
        if self.queued.load(SeqCst) > 0 {
            let woken = {
                let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
                self.queued.store(0, SeqCst);
                std::mem::take(&mut *queue)
            };
            for thread in woken {
                thread.unpark();
            }
        }
    }

    fn wait<G>(
        &self,
        until: Option<(&dyn Clock, Duration)>,
        attempt: impl Fn() -> Option<G>,
    ) -> Option<G> {
        loop {
            {
                // A thread woken by something else is still in the queue: twice is harmless.
                let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
                queue.push(thread::current());
                self.queued.store(queue.len(), SeqCst);
            }
            if let Some(guard) = attempt() {
                return Some(guard);
            }
            match until {
                None => thread::park(),
                Some((clock, at)) => {
                    let left = at.saturating_sub(clock.monotonic());
                    if left.is_zero() {
                        return None;
                    }
                    thread::park_timeout(left);
                }
            }
            if let Some(guard) = attempt() {
                return Some(guard);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::{AtomicBool, Ordering};

    use rustegon_sim_api::SystemClock;

    use super::*;

    /// Mutual exclusion and no lost wake-up: readers and writers over plain counters, every
    /// thread done well within the deadline of its last wait.
    #[test]
    fn pd_797_latch_excludes_and_wakes_every_waiter() {
        let (latch, clock) = (Latch::default(), SystemClock::new());
        let (inside, torn) = (AtomicUsize::new(0), AtomicBool::new(false));
        std::thread::scope(|s| {
            for t in 0..8 {
                let (latch, clock, inside, torn) = (&latch, &clock, &inside, &torn);
                s.spawn(move || {
                    for i in 0..20_000 {
                        let at = clock.monotonic() + Duration::from_secs(20);
                        let until = Some((clock as &dyn Clock, at));
                        if (i + t) % 4 == 0 {
                            let _held = latch.write(until).unwrap();
                            // Readers count 1 each, a writer 1000: alone or it is torn.
                            if inside.fetch_add(1000, Ordering::Relaxed) != 0 {
                                torn.store(true, Ordering::Relaxed);
                            }
                            inside.fetch_sub(1000, Ordering::Relaxed);
                        } else {
                            let _held = latch.read(until).unwrap();
                            if inside.fetch_add(1, Ordering::Relaxed) >= 1000 {
                                torn.store(true, Ordering::Relaxed);
                            }
                            inside.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert!(!torn.load(Ordering::Relaxed));
        assert_eq!(latch.writers.load(SeqCst), 0);
    }
}
