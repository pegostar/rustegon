// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Server benchmarks (performance-benchmarks.md §2a, PD-818): one workload through the Rust
//! driver against nodes that are already running.
//!
//! **Open loop.** Operation `n` is due at `n / rate` seconds after the start, whatever the
//! earlier ones did, and its latency counts from that moment: a server that stalls is charged
//! for the operations that waited behind the stall (coordinated omission). At most
//! `max_in_flight` operations are under way; one that could not start within a millisecond of
//! its due time is counted in `late`, and still measured from its due time.
//!
//! Every latency is kept (4 bytes) and the percentiles are exact, as in the storage benchmarks.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

use rustegon::{
    AtomicMode, BulkOperation, ChangeStream, Client, Collection, Document, Filter, IndexKeys, Sort,
    TransactionOptions, Update, Value, WatchOptions, doc,
};
use rustegon_sim_api::Clock;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::storage::{Latency, summarize};

/// What one operation of a workload does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// `find_by_id` of a loaded document (BM-READ-01).
    Read,
    /// `insert_one` of a new document (BM-INS-02).
    Insert,
    /// `update_one` by `_id` setting two fields (BM-UPD-01).
    Update,
    /// `delete_one` by `_id`, each loaded document once (BM-DEL-01).
    Delete,
    /// `find` by the indexed field `a`, one result (BM-IDX-01).
    IndexLookup,
    /// A transaction of four reads and four updates by `_id` (BM-TXN-01; BM-TXN-03 with `zipf`).
    Txn,
    /// TPC-C-like `NewOrder` and `Payment` transactions, 45 to 43; `keys` is the number of
    /// warehouses, see `tpcc` for the reduced tables (BM-TXN-02).
    Tpcc,
    /// Orders of 30 days grouped by day; the `keys` orders spread over `DAYS` (BM-QRY-02).
    GroupByDay,
    /// `bulk_write` of `batch` new documents, not atomic (BM-BLK-01).
    Bulk,
    /// As `insert`, with a change stream open: [`RunResult::events`] measures from the due time
    /// of an insert to its event (BM-CDC-01).
    ChangeEvents,
    /// An insert that expires `ttl_seconds` after its due time and a `find_by_id` of a loaded
    /// document; [`RunResult::events`] measures from the expiry to the event of the physical
    /// delete, the change stream's own delay included (BM-TTL-01).
    Expiry,
    /// `find` of the `results` documents with `a` from a drawn value on, in the order of the
    /// index on `a` (BM-QRY-01; `indexes` at least 1, `keys` above `results`).
    RangeQuery,
    /// `find` of every document ordered by `b`, which no index of a workload without indexes
    /// covers: a full scan and a sort, every row read back (BM-SORT-01, PD-814).
    Sort,
}

/// A workload definition (`bench/workloads/*.toml` with an `op`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    /// Benchmark id, e.g. `BM-READ-01`.
    pub id: String,
    /// The operation.
    pub op: Op,
    /// Documents loaded before the run (`_id` 0..keys).
    pub keys: u64,
    /// Bytes of the string payload of each document.
    pub payload_size: usize,
    /// Secondary indexes of the collection: 0, 1 (`a`) or 2 (`a`, `b`).
    #[serde(default)]
    pub indexes: u8,
    /// Operations per second.
    pub rate: u64,
    /// Measured seconds.
    pub seconds: u64,
    /// Seconds run before them at the same rate, reported apart.
    pub warmup_seconds: u64,
    /// Documents a range query returns (BM-QRY-01: 100).
    #[serde(default = "hundred")]
    pub results: u64,
    /// Documents of one bulk write.
    #[serde(default = "thousand")]
    pub batch: u64,
    /// Exponent of a Zipf distribution of the keys, key 0 the hottest; 0 is uniform.
    #[serde(default)]
    pub zipf: f64,
    /// Seconds a document of [`Op::Expiry`] lives.
    #[serde(default = "minute")]
    pub ttl_seconds: u64,
    /// End a phase with its time: operations not started by then are left out and counted in
    /// [`Phase::skipped`]. For a rate the store may not reach, which else runs until the last one.
    #[serde(default)]
    pub stop_on_time: bool,
    /// Operations under way at most.
    pub max_in_flight: usize,
    /// Seed of the key choices.
    pub seed: u64,
}

fn hundred() -> u64 {
    100
}

fn thousand() -> u64 {
    1000
}

fn minute() -> u64 {
    60
}

/// Days the orders of [`Op::GroupByDay`] are spread over.
const DAYS: u64 = 360;
const DAY_MS: u64 = 86_400_000;
/// Longest wait for the events of the last operations: `ttl.max_lag_secs` and a margin.
const DRAIN: Duration = Duration::from_mins(15);

/// One phase of a run.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Phase {
    /// Operations due.
    pub due: u64,
    /// Operations that ended without an error.
    pub ok: u64,
    /// Errors by text of their code (`RGN-2001`, or the message without one).
    pub errors: BTreeMap<String, u64>,
    /// Operations started more than a millisecond after they were due.
    pub late: u64,
    /// Operations due and never started (`stop_on_time`): the latencies leave them out, so with
    /// any of them the figure of the run is `ops_per_sec`.
    pub skipped: u64,
    /// Transactions begun, those tried again included; 0 for operations without one.
    pub attempts: u64,
    /// Seconds from the first due time to the end of the last operation.
    pub seconds: f64,
    /// Successful operations per second.
    pub ops_per_sec: f64,
    /// Longest time without an operation succeeding, from the first due time on: how long a
    /// store was gone (BM-FAIL-01).
    pub longest_gap_seconds: f64,
    /// Latency of the successful operations, from their due time.
    pub latency: Latency,
    /// The same by kind, for an operation of several kinds.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub kinds: BTreeMap<&'static str, Latency>,
}

/// The change stream events of the measured operations.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Events {
    /// Operations that ended without an error, so events to come.
    pub expected: u64,
    /// Events received within `DRAIN` of the last operation.
    pub received: u64,
    /// What [`Op`] says it is.
    pub latency: Latency,
}

/// What one run measured.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunResult {
    /// The workload as run.
    pub workload: Workload,
    /// Seconds the load of the documents took.
    pub load_seconds: f64,
    /// The warm-up.
    pub warmup: Phase,
    /// The measured phase.
    pub measured: Phase,
    /// The change events of the measured phase, for the operations that watch them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<Events>,
}

/// xorshift64*: key choices only.
struct Keys {
    state: u64,
    /// The cumulative weights of the keys of a Zipf distribution; empty: uniform.
    cumulative: Vec<f64>,
}

impl Keys {
    #[allow(clippy::cast_precision_loss)] // key counts far below 2^53
    fn new(w: &Workload) -> Self {
        let mut sum = 0.0;
        let cumulative = if w.zipf > 0.0 {
            (1..=w.keys)
                .map(|rank| {
                    sum += (rank as f64).powf(-w.zipf);
                    sum
                })
                .collect()
        } else {
            Vec::new()
        };
        Self {
            state: w.seed | 1,
            cumulative,
        }
    }

    #[allow(clippy::cast_precision_loss)] // 53 random bits are what an f64 holds
    fn below(&mut self, n: u64) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        let random = self.state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        let Some(total) = self.cumulative.last() else {
            return random % n.max(1);
        };
        let at = (random >> 11) as f64 / (1u64 << 53) as f64 * total;
        self.cumulative.partition_point(|c| *c <= at) as u64
    }
}

/// How many operations are due `elapsed` after the start, of `total` at `rate` per second:
/// the first one at once, then one per period.
fn due_by(elapsed: Duration, rate: u64, total: u64) -> u64 {
    let due = elapsed.as_nanos() * u128::from(rate) / 1_000_000_000 + 1;
    u64::try_from(due).unwrap_or(u64::MAX).min(total)
}

/// When operation `n` is due, after the start: the first nanosecond at which [`due_by`] counts
/// it (rounded up, or it would be due before the clock releases it).
fn due_at(n: u64, rate: u64) -> Duration {
    Duration::from_nanos(n.saturating_mul(1_000_000_000).div_ceil(rate.max(1)))
}

fn signed(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Fails unless `rows` are `expected`: a query that lost rows must not pass for a fast one.
fn all_rows(rows: usize, expected: u64) -> rustegon::Result<()> {
    if rows as u64 == expected {
        return Ok(());
    }
    let short = format!("{rows} rows of {expected}");
    Err(rustegon::Error::application(std::io::Error::other(short)))
}

/// The document `_id` = `id` of the plain data set.
fn item(id: i64, pad: String) -> Document {
    doc! { "_id" => id, "a" => id, "b" => id % 1000, "n" => 0i64, "pad" => pad }
}

/// The reduced TPC-C tables of [`Op::Tpcc`], all in one collection, a range of ids for each.
/// A warehouse has 10 districts, 300 customers and 1 000 stock rows (TPC-C: 10, 30 000 and
/// 100 000), an order its 10 lines embedded; every order stays in its warehouse.
mod tpcc {
    pub const DISTRICTS: u64 = 10;
    pub const CUSTOMERS: u64 = 300;
    pub const STOCK: u64 = 1000;
    const TABLE: u64 = 1_000_000_000;

    pub fn warehouse(w: u64) -> u64 {
        w
    }
    pub fn district(w: u64, d: u64) -> u64 {
        TABLE + w * DISTRICTS + d % DISTRICTS
    }
    pub fn customer(w: u64, c: u64) -> u64 {
        2 * TABLE + w * CUSTOMERS + c % CUSTOMERS
    }
    pub fn stock(w: u64, i: u64) -> u64 {
        3 * TABLE + w * STOCK + i % STOCK
    }
    pub fn order(n: u64) -> u64 {
        4 * TABLE + n
    }

    /// The ids loaded for `warehouses`.
    pub fn loaded(warehouses: u64) -> impl Iterator<Item = u64> {
        (0..warehouses).flat_map(|w| {
            std::iter::once(warehouse(w))
                .chain((0..DISTRICTS).map(move |d| district(w, d)))
                .chain((0..CUSTOMERS).map(move |c| customer(w, c)))
                .chain((0..STOCK).map(move |i| stock(w, i)))
        })
    }
}

/// A `NewOrder` or a `Payment`; `mix` draws which one and what it touches.
async fn tpcc_one(
    client: &Client,
    items: &Collection,
    (warehouse, n, mix): (u64, u64, u64),
    attempts: &AtomicU64,
) -> rustegon::Result<&'static str> {
    // `mix` spread by a multiplication (Knuth): one draw feeds the independent choices.
    let part = |i: u64| (mix + i).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
    let new_order = part(0) % 88 < 45;
    let district = Filter::id(signed(tpcc::district(warehouse, part(1))));
    let customer = Filter::id(signed(tpcc::customer(warehouse, part(2))));
    // In the order of their ids, as TPC-C allows, so that two orders do not deadlock.
    let mut lines: Vec<u64> = (3..13).map(|i| tpcc::stock(warehouse, part(i))).collect();
    lines.sort_unstable();
    lines.dedup();
    let name = items.name().to_owned();
    client
        .with_transaction(TransactionOptions::new(), |tx| {
            attempts.fetch_add(1, Ordering::Relaxed);
            let (name, lines) = (name.clone(), lines.clone());
            let (district, customer) = (district.clone(), customer.clone());
            async move {
                let items = tx.collection(&name);
                if new_order {
                    items
                        .update_one(district, Update::new().inc("next", 1i64))
                        .await?;
                    items.find(customer).to_list().await?;
                    let mut ordered = Vec::with_capacity(lines.len());
                    for id in lines {
                        let id = signed(id);
                        items.find_by_id(id).await?;
                        let taken = Update::new().inc("n", -1i64);
                        items.update_one(Filter::id(id), taken).await?;
                        ordered.push(Value::Object(doc! { "item" => id, "qty" => 1i64 }));
                    }
                    let id = signed(tpcc::order(n));
                    items
                        .insert_one(doc! { "_id" => id, "lines" => Value::Array(ordered) })
                        .await?;
                } else {
                    let paid = || Update::new().inc("n", 1i64);
                    let house = Filter::id(signed(tpcc::warehouse(warehouse)));
                    items.update_one(house, paid()).await?;
                    items.update_one(district, paid()).await?;
                    items.update_one(customer, paid()).await?;
                }
                Ok(())
            }
        })
        .await?;
    Ok(if new_order { "new_order" } else { "payment" })
}

/// One operation; `n` is its number over the whole run, `picks` the keys drawn for it,
/// `expires` when a document of [`Op::Expiry`] does. Returns its kind.
#[allow(clippy::too_many_lines)] // one short arm per operation
async fn one(
    client: &Client,
    items: &Collection,
    w: &Workload,
    n: u64,
    picks: [u64; 8],
    expires: i64,
    attempts: &AtomicU64,
) -> rustegon::Result<&'static str> {
    let key = signed(picks[0]);
    let done = match w.op {
        Op::Tpcc => return tpcc_one(client, items, (picks[0], n, picks[1] + n), attempts).await,
        Op::GroupByDay => {
            let from = picks[0] % (DAYS - 30) * DAY_MS;
            let text = format!(
                "FROM {} WHERE at >= $from AND at < $to \
                 |> GROUP BY date_trunc('day', at) AS day AGG orders = count(*), total = sum(total)",
                items.name()
            );
            let params = doc! {
                "from" => Value::DateTime(signed(from)),
                "to" => Value::DateTime(signed(from + 30 * DAY_MS)),
            };
            let db = client.database(items.database_name());
            let rows = db.query(&text, params).await?.to_list().await?;
            all_rows(rows.len(), 30)
        }
        Op::Bulk => {
            let first = signed(w.keys + n * w.batch);
            let pad = "x".repeat(w.payload_size);
            let documents = (first..first + signed(w.batch))
                .map(|id| BulkOperation::Insert(item(id, pad.clone())))
                .collect();
            let result = items
                .bulk_write(documents)
                .ordered(false)
                .atomic(AtomicMode::NonAtomic)
                .await?;
            all_rows(usize::try_from(result.inserted_count).unwrap_or(0), w.batch)
        }
        Op::Expiry => {
            let mut document = item(signed(w.keys + n), "x".repeat(w.payload_size));
            document.insert("_expiresAt", Value::DateTime(expires));
            items.insert_one(document).await?;
            items.find_by_id(key).await.map(drop)
        }
        Op::Read => items.find_by_id(key).await.map(drop),
        Op::Insert | Op::ChangeEvents => {
            let document = item(signed(w.keys + n), "x".repeat(w.payload_size));
            items.insert_one(document).await.map(drop)
        }
        Op::Update => {
            let update = Update::new().set("n", signed(n)).set("m", key);
            items.update_one(Filter::id(key), update).await.map(drop)
        }
        Op::Delete => items.delete_one(Filter::id(signed(n))).await.map(drop),
        Op::IndexLookup => items.find(Filter::eq("a", key)).to_list().await.map(drop),
        Op::RangeQuery => {
            // A start that leaves `results` documents above it: every query returns as many.
            let from = key % signed(w.keys.saturating_sub(w.results).max(1));
            let to = from + signed(w.results);
            let range = Filter::and([Filter::gte("a", from), Filter::lt("a", to)]);
            let rows = items.find(range).sort(Sort::asc("a")).to_list().await?;
            all_rows(rows.len(), w.results)
        }
        Op::Sort => {
            let rows = items
                .find(Filter::empty())
                .sort(Sort::asc("b"))
                .to_list()
                .await?;
            all_rows(rows.len(), w.keys)
        }
        Op::Txn => {
            let name = items.name().to_owned();
            client
                .with_transaction(TransactionOptions::new(), |tx| {
                    attempts.fetch_add(1, Ordering::Relaxed);
                    let name = name.clone();
                    async move {
                        let items = tx.collection(&name);
                        for k in &picks[..4] {
                            items.find_by_id(signed(*k)).await?;
                        }
                        for k in &picks[4..] {
                            let update = Update::new().inc("n", 1i64);
                            items.update_one(Filter::id(signed(*k)), update).await?;
                        }
                        Ok(())
                    }
                })
                .await
        }
    };
    done.map(|()| "all")
}

/// Latencies by kind, errors by code, and when each operation succeeded.
type Samples = Arc<
    Mutex<(
        BTreeMap<&'static str, Vec<Duration>>,
        BTreeMap<String, u64>,
        Vec<Duration>,
    )>,
>;

/// The longest time between two of `ends`, or from `start` to the first of them.
fn longest_gap(start: Duration, mut ends: Vec<Duration>) -> Duration {
    ends.sort_unstable();
    let mut before = start;
    let mut longest = Duration::ZERO;
    for end in ends {
        longest = longest.max(end.saturating_sub(before));
        before = before.max(end);
    }
    longest
}

/// The events a change stream delivered, by the `_id` of the document, with their arrival.
type Arrivals = Arc<Mutex<BTreeMap<i64, Duration>>>;

/// Notes the events of `stream` until it ends; a failure of the stream shows as events that
/// did not come.
async fn listen(mut stream: ChangeStream, clock: Arc<dyn Clock>, arrivals: Arrivals) {
    while let Ok(Some(event)) = stream.next().await {
        if let Value::Int64(id) = event.id {
            arrivals
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id, clock.monotonic());
        }
    }
}

/// Runs operations `from..to` of the schedule that began at `start` (monotonic).
#[allow(clippy::too_many_lines)] // the schedule, then the sums of its operations
async fn phase(
    client: &Client,
    items: &Collection,
    clock: &Arc<dyn Clock>,
    w: &Arc<Workload>,
    (from, to): (u64, u64),
    start: Duration,
    keys: &mut Keys,
) -> Phase {
    let samples: Samples = Arc::default();
    let attempts = Arc::new(AtomicU64::new(0));
    // The wall clock at `start`: an expiry is a due time plus the life of the document.
    let wall = clock.wall().duration_since(UNIX_EPOCH).unwrap_or_default();
    let born = (wall + start).saturating_sub(clock.monotonic());
    let in_flight = Arc::new(Semaphore::new(w.max_in_flight.max(1)));
    let total = w.rate * (w.warmup_seconds + w.seconds);
    let (mut n, mut late, mut skipped) = (from, 0u64, 0u64);
    let end = start + due_at(to, w.rate);
    while n < to {
        let elapsed = clock.monotonic().saturating_sub(start);
        let until = due_by(elapsed, w.rate, total).min(to);
        if n >= until {
            // Not a sleep: a timer of the operating system is as coarse as 16 ms (Windows) and
            // would release the operations in bursts, late by half of that. The scheduler
            // keeps one core of the load generator busy instead, and does not even yield in
            // the last 2 ms: on a busy runtime a yield can take longer than that.
            let next = start + due_at(n, w.rate);
            if next.saturating_sub(clock.monotonic()) > Duration::from_millis(2) {
                tokio::task::yield_now().await;
            } else {
                std::hint::spin_loop();
            }
            continue;
        }
        while n < until {
            // A closed semaphore cannot happen: it lives in this function.
            let Ok(permit) = Arc::clone(&in_flight).acquire_owned().await else {
                break;
            };
            if w.stop_on_time && clock.monotonic() >= end {
                skipped = to - n;
                n = to;
                break;
            }
            let due = start + due_at(n, w.rate);
            if clock.monotonic().saturating_sub(due) > Duration::from_millis(1) {
                late += 1;
            }
            let picks = std::array::from_fn(|_| keys.below(w.keys));
            let (client, items, clock, w, samples, attempts) = (
                client.clone(),
                items.clone(),
                Arc::clone(clock),
                Arc::clone(w),
                Arc::clone(&samples),
                Arc::clone(&attempts),
            );
            let expires = born + due_at(n, w.rate) + Duration::from_secs(w.ttl_seconds);
            let expires = i64::try_from(expires.as_millis()).unwrap_or(i64::MAX);
            tokio::spawn(async move {
                let done = one(&client, &items, &w, n, picks, expires, &attempts).await;
                let end = clock.monotonic();
                let latency = end.saturating_sub(due);
                let mut s = samples.lock().unwrap_or_else(PoisonError::into_inner);
                match done {
                    Ok(kind) => {
                        s.0.entry(kind).or_default().push(latency);
                        s.2.push(end);
                    }
                    Err(e) => {
                        let what = e
                            .code()
                            .map_or_else(|| e.to_string(), |c| format!("RGN-{c}"));
                        *s.1.entry(what).or_default() += 1;
                    }
                }
                drop(permit);
            });
            n += 1;
        }
    }
    // Every permit back: every operation ended.
    let all = u32::try_from(w.max_in_flight.max(1)).unwrap_or(u32::MAX);
    drop(in_flight.acquire_many(all).await);
    let seconds = clock
        .monotonic()
        .saturating_sub(start + due_at(from, w.rate))
        .as_secs_f64();
    let (by_kind, errors, ends) =
        std::mem::take(&mut *samples.lock().unwrap_or_else(PoisonError::into_inner));
    let latencies: Vec<Duration> = by_kind.values().flatten().copied().collect();
    let kinds = if by_kind.len() > 1 {
        by_kind
            .into_iter()
            .map(|(k, v)| (k, summarize(v)))
            .collect()
    } else {
        BTreeMap::new()
    };
    let ok = latencies.len() as u64;
    #[allow(clippy::cast_precision_loss)] // counts far below 2^53
    let ops_per_sec = if seconds > 0.0 {
        ok as f64 / seconds
    } else {
        0.0
    };
    Phase {
        due: to - from,
        ok,
        errors,
        late,
        skipped,
        attempts: attempts.load(Ordering::Relaxed),
        seconds,
        ops_per_sec,
        longest_gap_seconds: longest_gap(start + due_at(from, w.rate), ends).as_secs_f64(),
        latency: summarize(latencies),
        kinds,
    }
}

/// Loads the documents of `w`.
async fn load(items: &Collection, w: &Workload) -> rustegon::Result<()> {
    async fn all(
        to: &Collection,
        mut documents: impl Iterator<Item = Document>,
    ) -> rustegon::Result<()> {
        loop {
            let chunk: Vec<Document> = documents.by_ref().take(500).collect();
            if chunk.is_empty() {
                return Ok(());
            }
            to.insert_many(chunk).await?;
        }
    }
    let pad = "x".repeat(w.payload_size);
    match w.op {
        Op::Tpcc => {
            let rows = tpcc::loaded(w.keys)
                .map(|id| doc! { "_id" => signed(id), "n" => 0i64, "pad" => pad.clone() });
            all(items, rows).await
        }
        Op::GroupByDay => {
            let orders = (0..w.keys).map(|i| {
                doc! {
                    "_id" => signed(i),
                    "at" => Value::DateTime(signed(i * DAYS * DAY_MS / w.keys)),
                    "total" => signed(i % 500),
                    "pad" => pad.clone(),
                }
            });
            all(items, orders).await
        }
        _ => all(items, (0..w.keys).map(|i| item(signed(i), pad.clone()))).await,
    }
}

/// Opens the change stream of an operation that measures one.
async fn watch(
    db: &rustegon::Database,
    items: &Collection,
    op: Op,
) -> rustegon::Result<Option<ChangeStream>> {
    let filter = match op {
        Op::ChangeEvents => "op = 'insert'",
        Op::Expiry => {
            let on = format!("ALTER COLLECTION {} SET (ttl = true)", items.name());
            db.query(&on, Document::new()).await?;
            "op = 'delete' AND reason = 'ttl'"
        }
        _ => return Ok(None),
    };
    let options = WatchOptions {
        filter: Some(filter.into()),
        ..WatchOptions::default()
    };
    items.watch(options).await.map(Some)
}

/// Loads the documents and runs `workload` against the nodes of `uri`, in the collection
/// `collection` of the connection string's database, which must not exist. Spawn it: its
/// scheduler spins, which the thread of `block_on` must not do.
///
/// # Errors
/// A workload that cannot run, or a failure of the setup; errors of the measured operations
/// are counted, not returned.
pub async fn run(
    clock: Arc<dyn Clock>,
    uri: String,
    collection: String,
    workload: Workload,
) -> Result<RunResult, String> {
    let (uri, collection) = (uri.as_str(), collection.as_str());
    let w = Arc::new(workload);
    let total = w.rate * (w.warmup_seconds + w.seconds);
    if w.rate == 0 || w.seconds == 0 || w.keys == 0 || w.indexes > 2 {
        return Err("rate, seconds and keys must be positive, indexes at most 2".into());
    }
    if w.op == Op::Delete && w.keys < total {
        return Err(format!("a delete workload needs keys >= {total}"));
    }
    if w.op == Op::GroupByDay && w.keys < DAYS {
        return Err(format!("orders for every day need keys >= {DAYS}"));
    }
    let text = |e: rustegon::Error| e.to_string();
    let client = Client::from_connection_string(uri).map_err(text)?;
    let db = client.default_database();
    client
        .create_database(db.name())
        .if_not_exists(true)
        .await
        .map_err(text)?;
    db.create_collection(collection).await.map_err(text)?;
    let items = db.collection(collection);
    for (name, field) in [("by_a", "a"), ("by_b", "b")]
        .iter()
        .take(usize::from(w.indexes))
    {
        items
            .create_index(name, IndexKeys::asc(field))
            .await
            .map_err(text)?;
    }
    if w.op == Op::GroupByDay {
        let keys = IndexKeys::asc("at");
        items.create_index("by_at", keys).await.map_err(text)?;
    }
    let begun = clock.monotonic();
    load(&items, &w).await.map_err(text)?;
    let load_seconds = clock.monotonic().saturating_sub(begun).as_secs_f64();
    let mut keys = Keys::new(&w);
    let arrivals = Arrivals::default();
    let stream = watch(&db, &items, w.op).await.map_err(text)?;
    let listener =
        stream.map(|s| tokio::spawn(listen(s, Arc::clone(&clock), Arc::clone(&arrivals))));
    let start = clock.monotonic();
    let warm = w.rate * w.warmup_seconds;
    let warmup = phase(&client, &items, &clock, &w, (0, warm), start, &mut keys).await;
    let measured = phase(&client, &items, &clock, &w, (warm, total), start, &mut keys).await;
    let events = match listener {
        None => None,
        Some(listener) => {
            // From when an event of operation `n` counts.
            let life = match w.op {
                Op::Expiry => Duration::from_secs(w.ttl_seconds),
                _ => Duration::ZERO,
            };
            let until = clock.monotonic() + life + DRAIN;
            let first = signed(w.keys + warm);
            let latencies = loop {
                let latencies: Vec<Duration> = arrivals
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .range(first..)
                    .map(|(id, at)| {
                        let n = u64::try_from(*id).unwrap_or(0) - w.keys;
                        at.saturating_sub(start + due_at(n, w.rate) + life)
                    })
                    .collect();
                if latencies.len() as u64 >= measured.ok
                    || clock.monotonic() >= until
                    || listener.is_finished()
                {
                    break latencies;
                }
                clock.sleep(Duration::from_millis(200)).await;
            };
            listener.abort();
            Some(Events {
                expected: measured.ok,
                received: latencies.len() as u64,
                latency: summarize(latencies),
            })
        }
    };
    client.close().await;
    Ok(RunResult {
        workload: Workload::clone(&w),
        load_seconds,
        warmup,
        measured,
        events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The schedule is the rate, whatever the operations do: after 2.5 s at 400 per second a
    /// thousand are due, each at its own time, and never more than the run holds.
    #[test]
    fn operations_are_due_by_the_clock_alone() {
        assert_eq!(due_by(Duration::ZERO, 400, 10_000), 1);
        assert_eq!(due_by(Duration::from_millis(2500), 400, 10_000), 1001);
        assert_eq!(due_by(Duration::from_secs(60), 400, 10_000), 10_000);
        assert_eq!(due_at(1000, 400), Duration::from_millis(2500));
        // Operation `n` is released at its due time, not a period later (a first version did
        // that: every latency was one period too long).
        for rate in [200, 1000, 60_000] {
            for n in [1, 7, 59_999, 123_457] {
                let at = due_at(n, rate);
                assert_eq!(due_by(at, rate, u64::MAX), n + 1);
                let just_before = at.saturating_sub(Duration::from_nanos(1));
                assert_eq!(due_by(just_before, rate, u64::MAX), n);
            }
        }
    }

    /// BM-FAIL-01: the gap is between successes in the order they ended, the wait for the first
    /// one included.
    #[test]
    fn longest_gap_is_between_successes() {
        let s = Duration::from_secs;
        assert_eq!(longest_gap(s(10), vec![s(19), s(11), s(12)]), s(7));
        assert_eq!(longest_gap(s(10), vec![s(15), s(16)]), s(5));
        assert_eq!(longest_gap(s(10), vec![]), Duration::ZERO);
    }

    fn workload(zipf: f64) -> Workload {
        toml::from_str(&format!(
            "id = 'x'\nop = 'txn'\nkeys = 1000\npayload_size = 0\nrate = 1\nseconds = 1\n\
             warmup_seconds = 0\nmax_in_flight = 1\nseed = 7\nzipf = {zipf:?}"
        ))
        .unwrap()
    }

    /// BM-TXN-03: with exponent 0.99 over 1 000 keys the hottest takes 1/H of the draws, about
    /// 13 %, and every draw is a key; without `zipf` it takes one in a thousand.
    #[test]
    fn zipf_draws_make_the_first_keys_hot() {
        for (zipf, low, high) in [(0.99, 12_000, 14_500), (0.0, 50, 150)] {
            let mut keys = Keys::new(&workload(zipf));
            let draws: Vec<u64> = (0..100_000).map(|_| keys.below(1000)).collect();
            assert!(draws.iter().all(|k| *k < 1000));
            let hottest = draws.iter().filter(|k| **k == 0).count();
            assert!((low..high).contains(&hottest), "{zipf}: {hottest}");
        }
    }

    /// The tables of BM-TXN-02 do not overlap, and what a transaction draws was loaded.
    #[test]
    fn tpcc_rows_are_distinct_and_loaded() {
        let ids: std::collections::BTreeSet<u64> = tpcc::loaded(3).collect();
        let each = 1 + tpcc::DISTRICTS + tpcc::CUSTOMERS + tpcc::STOCK;
        assert_eq!(ids.len() as u64, 3 * each);
        for draw in [0, 9, 12_345_678_901] {
            assert!(ids.contains(&tpcc::district(2, draw)));
            assert!(ids.contains(&tpcc::customer(2, draw)));
            assert!(ids.contains(&tpcc::stock(2, draw)));
            assert!(!ids.contains(&tpcc::order(draw)));
        }
    }
}
