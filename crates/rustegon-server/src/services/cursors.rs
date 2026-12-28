// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The server's cursor registry (FR-QL-006, query-language.md §5.2, protocol.md §3/§6,
//! PD-041, PD-049, PD-053).
//!
//! An `Execute` with `max_batches` that does not reach the end of its result leaves its engine
//! cursor ([`OwnedCursor`]) here under a random 128-bit id (`ResultBatch.cursor_id`); `GetMore`
//! checks it out for one batch and puts it back, `KillCursor` or reading to the end removes it.
//!
//! Rules (*Provisional (PD-053)*):
//! - **Owner**: the principal that executed the query; another caller gets RGN-1030.
//! - **Idle timeout** `cursor_idle_timeout` (FR-QL-006: 10 min) without a `GetMore`: the
//!   cursor is closed by the sweep (or lazily on its next use) and its id becomes unknown
//!   (RGN-1030). The engine bounds a cursor's snapshot by `txn.max_duration` (60 s, RGN-2003
//!   on the next batch) until reads at a pinned timestamp exist (PD-049).
//! - **Bounds**: `max_cursors` per node, `max_cursors_per_principal`, and a memory reservation
//!   per idle cursor against `cursor_memory_budget` / `cursor_memory_per_principal`; beyond
//!   them RGN-5004 (retryable). It is `cursor_reservation_bytes` (its pending operator batch)
//!   and what its blocking stages hold (PD-814: the rows of an `ORDER BY` without an index),
//!   which a stream that waits for its client reserves too.
//! - **One batch at a time**: a `GetMore` racing another `GetMore` of the same cursor gets
//!   RGN-1001 (the cursor is in use).
//! - **Cancellation**: a `GetMore` whose client goes away or whose deadline passes kills the
//!   cursor (its half-read batch cannot be handed out again); the batch in progress stops
//!   within one operator batch through the cursor's [`CancelHandle`].

use std::{
    collections::HashMap,
    fmt::Write as _,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use rustegon_common::{Error, ErrorCode};
use rustegon_engine::{CancelHandle, OwnedCursor};
use rustegon_sim_api::{Clock, Rng};

use super::data::DataPlaneConfig;

/// One open cursor.
pub(crate) struct CursorEntry {
    pub(crate) owner: Option<String>,
    /// `None` while a `GetMore` holds the cursor.
    slot: Mutex<Option<OwnedCursor>>,
    pub(crate) cancel: CancelHandle,
    last_used: Mutex<Duration>,
    reserved: Mutex<Reservation>,
    /// Monotonic time at which the query started (`QueryStats.execution_time_us`).
    pub(crate) started: Duration,
    /// The interactive transaction the cursor reads through, if any.
    pub(crate) txn: Option<String>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Each protected value is replaced in one assignment: a panic cannot leave it torn.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default, Clone, Copy)]
struct Usage {
    count: usize,
    bytes: usize,
}

#[derive(Default)]
struct Used {
    per_owner: HashMap<Option<String>, Usage>,
    total: Usage,
}

/// The bounds on open cursors and on the memory they and the streams hold.
struct Budget {
    used: Mutex<Used>,
    max_global: usize,
    max_per_owner: usize,
    bytes_global: usize,
    bytes_per_owner: usize,
}

/// A share of the [`Budget`], given back when dropped.
pub(crate) struct Reservation {
    budget: Arc<Budget>,
    owner: Option<String>,
    has: Usage,
}

impl Reservation {
    /// Makes it `count` cursors and `bytes`; unchanged on an error.
    ///
    /// # Errors
    /// RGN-5004 when it grows beyond a bound.
    fn set(&mut self, count: usize, bytes: usize) -> Result<(), Error> {
        let (b, has) = (&*self.budget, self.has);
        if (count, bytes) == (has.count, has.bytes) {
            return Ok(());
        }
        let mut used = lock(&b.used);
        let after = |u: Usage| Usage {
            count: u.count - has.count + count,
            bytes: (u.bytes - has.bytes).saturating_add(bytes),
        };
        let total = after(used.total);
        let mine = after(used.per_owner.get(&self.owner).copied().unwrap_or_default());
        let more_count = count > has.count;
        let more_bytes = bytes > has.bytes;
        if more_count && (total.count > b.max_global || mine.count > b.max_per_owner)
            || more_bytes && (total.bytes > b.bytes_global || mine.bytes > b.bytes_per_owner)
        {
            return Err(Error::new(
                ErrorCode::ResourceExhausted,
                "too many open cursors",
            ));
        }
        used.total = total;
        if mine.count == 0 && mine.bytes == 0 {
            used.per_owner.remove(&self.owner);
        } else {
            used.per_owner.insert(self.owner.clone(), mine);
        }
        self.has = Usage { count, bytes };
        Ok(())
    }

    /// Reserves what `cursor`, whose client is slow to read, holds beyond a batch.
    ///
    /// # Errors
    /// RGN-5004 beyond the memory bounds.
    pub(crate) fn hold(&mut self, cursor: &OwnedCursor) -> Result<(), Error> {
        self.set(self.has.count, cursor.held_bytes())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // Giving back cannot fail.
        let _ = self.set(0, 0);
    }
}

/// The cursor registry (module docs).
pub(crate) struct CursorRegistry {
    cursors: Mutex<HashMap<String, Arc<CursorEntry>>>,
    budget: Arc<Budget>,
    clock: Arc<dyn Clock>,
    idle_timeout: Duration,
    reservation: usize,
}

pub(crate) fn not_found() -> Error {
    Error::new(ErrorCode::NotFound, "cursor not found").with_detail("kind", "cursor")
}

impl CursorRegistry {
    pub(crate) fn new(clock: Arc<dyn Clock>, config: &DataPlaneConfig) -> Self {
        Self {
            cursors: Mutex::default(),
            budget: Arc::new(Budget {
                used: Mutex::default(),
                max_global: config.max_cursors,
                max_per_owner: config.max_cursors_per_principal,
                bytes_global: config.cursor_memory_budget,
                bytes_per_owner: config.cursor_memory_per_principal,
            }),
            clock,
            idle_timeout: config.cursor_idle_timeout,
            reservation: config.cursor_reservation_bytes,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Arc<CursorEntry>>> {
        lock(&self.cursors)
    }

    /// An empty reservation of `owner`.
    pub(crate) fn reserve(&self, owner: Option<String>) -> Reservation {
        Reservation {
            budget: Arc::clone(&self.budget),
            owner,
            has: Usage::default(),
        }
    }

    /// Registers `cursor` for `owner` and returns its id.
    ///
    /// # Errors
    /// RGN-5004 beyond the count or memory bounds (the cursor is then dropped: closed).
    pub(crate) fn register(
        &self,
        cursor: OwnedCursor,
        owner: Option<String>,
        started: Duration,
        rng: &dyn Rng,
        txn: Option<String>,
    ) -> Result<String, Error> {
        let mut raw = [0u8; 16];
        rng.fill_bytes(&mut raw);
        let mut id = String::with_capacity(32);
        for b in raw {
            let _ = write!(id, "{b:02x}");
        }
        let mut reserved = self.reserve(owner.clone());
        reserved.set(1, self.reservation.saturating_add(cursor.held_bytes()))?;
        let entry = Arc::new(CursorEntry {
            owner,
            cancel: cursor.cancel_handle(),
            slot: Mutex::new(Some(cursor)),
            last_used: Mutex::new(self.clock.monotonic()),
            reserved: Mutex::new(reserved),
            started,
            txn,
        });
        self.lock().insert(id.clone(), entry);
        Ok(id)
    }

    /// Checks the cursor out for one batch.
    ///
    /// # Errors
    /// RGN-1030 (unknown, expired or another owner's), RGN-1001 (in use by another call).
    pub(crate) fn checkout(
        &self,
        id: &str,
        owner: Option<&str>,
    ) -> Result<(Arc<CursorEntry>, OwnedCursor), Error> {
        let entry = self
            .lock()
            .get(id)
            .cloned()
            .filter(|e| e.owner.as_deref() == owner)
            .ok_or_else(not_found)?;
        let mut slot = lock(&entry.slot);
        let idle_for = self
            .clock
            .monotonic()
            .saturating_sub(*lock(&entry.last_used));
        if slot.is_some() && idle_for > self.idle_timeout {
            let expired = slot.take();
            drop(slot);
            self.remove(id);
            close_off_thread(expired);
            return Err(not_found());
        }
        let cursor = slot.take().ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidArgument,
                "the cursor is in use by another call",
            )
        })?;
        drop(slot);
        Ok((entry, cursor))
    }

    /// Returns a cursor after a batch, reserving what it holds now.
    ///
    /// # Errors
    /// RGN-5004 when it holds more than before, beyond the memory bounds: the caller removes it.
    pub(crate) fn put_back(
        &self,
        entry: &CursorEntry,
        cursor: OwnedCursor,
    ) -> Result<(), (Box<OwnedCursor>, Error)> {
        let bytes = self.reservation.saturating_add(cursor.held_bytes());
        let reserved = lock(&entry.reserved).set(1, bytes);
        if let Err(e) = reserved {
            return Err((Box::new(cursor), e));
        }
        *lock(&entry.last_used) = self.clock.monotonic();
        *lock(&entry.slot) = Some(cursor);
        Ok(())
    }

    /// Whether the cursor `id` is registered here.
    pub(crate) fn contains(&self, id: &str) -> bool {
        self.lock().contains_key(id)
    }

    /// Forgets the cursor `id` (its handle, if checked in, is returned to be closed).
    pub(crate) fn remove(&self, id: &str) -> Option<OwnedCursor> {
        let entry = self.lock().remove(id)?;
        // A batch still running keeps the entry, not its reservation.
        drop(std::mem::replace(
            &mut *lock(&entry.reserved),
            self.reserve(None),
        ));
        lock(&entry.slot).take()
    }

    /// `KillCursor`: `false` if unknown (kill is idempotent).
    pub(crate) fn kill(&self, id: &str, owner: Option<&str>) -> bool {
        let known = self
            .lock()
            .get(id)
            .is_some_and(|e| e.owner.as_deref() == owner);
        if !known {
            return false;
        }
        if let Some(entry) = self.lock().get(id) {
            // Stops a batch in progress (a racing GetMore then fails and drops the cursor).
            entry.cancel.cancel();
        }
        close_off_thread(self.remove(id));
        true
    }

    /// Closes cursors idle beyond the timeout. Blocking (closing commits read-only snapshots).
    pub(crate) fn sweep_blocking(&self) {
        let now = self.clock.monotonic();
        let expired: Vec<String> = self
            .lock()
            .iter()
            .filter(|(_, e)| {
                lock(&e.slot).is_some()
                    && now.saturating_sub(*lock(&e.last_used)) > self.idle_timeout
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(cursor) = self.remove(&id) {
                close(cursor);
            }
        }
    }

    /// Closes every registered cursor (graceful shutdown, PD-054) and returns how many were
    /// closed. A cursor checked out by a batch still running is cancelled; that batch then
    /// fails and drops (closes) it. Blocking.
    pub(crate) fn close_all_blocking(&self) -> usize {
        let ids: Vec<String> = self.lock().keys().cloned().collect();
        let mut closed = 0;
        for id in ids {
            if let Some(entry) = self.lock().get(&id) {
                entry.cancel.cancel();
            }
            if let Some(cursor) = self.remove(&id) {
                close(cursor);
                closed += 1;
            }
        }
        closed
    }

    /// Open cursors (tests, diagnostics).
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }
}

fn close(cursor: OwnedCursor) {
    // A read-only snapshot: a failed close only means the commit of nothing failed.
    if let Err(e) = cursor.close() {
        tracing::debug!(error = %e, "closing an expired cursor failed");
    }
}

/// Closes a cursor without blocking the caller's async worker.
pub(crate) fn close_off_thread(cursor: Option<OwnedCursor>) {
    let Some(cursor) = cursor else {
        return;
    };
    match tokio::runtime::Handle::try_current() {
        Ok(rt) => drop(rt.spawn_blocking(move || close(cursor))),
        Err(_) => close(cursor),
    }
}
