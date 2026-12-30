// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Single-core benchmarks without a store: BM-DOC-01 (`RDoc` codec, NFR-PERF-010) and
//! BM-PLAN-01 (parse, bind and plan of a statement, NFR-PERF-011).
//!
//! An operation is shorter than the clock is precise, so `BATCH` of them are timed together
//! and a sample is their mean: the percentiles are of batches, not of single operations.

use std::{collections::BTreeMap, hint::black_box, time::Duration};

use rustegon_catalog::{
    CollectionDescriptor, CollectionKind, CollectionOptions, DatabaseDescriptor, DatabaseOptions,
    DescriptorState, IndexDescriptor, IndexField, IndexKind, IndexOrigin, IndexScope, IndexState,
    ShardKey, ShardStrategy,
};
use rustegon_doc::{Document, ObjectId, Value, rdoc};
use rustegon_query::{
    ExecResult, Params,
    bind::{Binder, BoundStatement, CatalogView},
    parse_statement,
    plan::{RuleBasedChooser, plan_query},
};
use rustegon_sim_api::Clock;
use serde::{Deserialize, Serialize};

use crate::storage::{Latency, summarize};

/// Operations timed together.
const BATCH: u32 = 100;

/// What a workload measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// BM-DOC-01: encode and decode of a DS-DOC-1K document.
    Rdoc,
    /// BM-PLAN-01: the text of a statement to its physical plan. The catalog is in memory and
    /// the chooser is the rule-based one: reading descriptors and statistics is not in it.
    Plan,
}

/// A workload definition (`bench/workloads/bm-{doc,plan}-01.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    /// Benchmark id.
    pub id: String,
    /// What it measures.
    pub kind: Kind,
    /// Timed batches per operation, after a tenth as many untimed ones.
    pub batches: u32,
}

/// What one run measured.
#[derive(Debug, Clone, Serialize)]
pub struct RunResult {
    /// The workload as run.
    pub workload: Workload,
    /// Operations per sample.
    pub batch: u32,
    /// Bytes of the encoded document (BM-DOC-01).
    pub document_bytes: Option<usize>,
    /// Time of one operation, by operation.
    pub operations: BTreeMap<String, Latency>,
}

/// A DS-DOC-1K document: 12 fields, a nested object and an array of 5, about 1 KiB.
fn document() -> Document {
    let mut address = Document::new();
    for (name, value) in [
        ("street", "12 Example Street"),
        ("city", "Springfield"),
        ("zip", "00100"),
    ] {
        address.insert(name, Value::String(value.into()));
    }
    let mut d = Document::new();
    d.insert("_id", Value::ObjectId(ObjectId([7; 12])));
    d.insert("name", Value::String("A customer of the data set".into()));
    d.insert("email", Value::String("customer@example.com".into()));
    d.insert("status", Value::String("active".into()));
    d.insert("age", Value::Int64(42));
    d.insert("visits", Value::Int64(123_456));
    d.insert("score", Value::Float64(98.25));
    d.insert("vip", Value::Bool(true));
    d.insert("createdAt", Value::DateTime(1_790_000_000_000));
    d.insert("address", Value::Object(address));
    d.insert("tags", Value::Array((0..5).map(Value::Int64).collect()));
    d.insert("notes", Value::String("x".repeat(720)));
    d
}

/// A collection `orders` with two indexes, whatever the names asked for.
struct Catalog;

impl CatalogView for Catalog {
    fn database(&mut self, name: &str) -> ExecResult<Option<DatabaseDescriptor>> {
        Ok(Some(DatabaseDescriptor {
            id: 1,
            name: name.into(),
            version: 1,
            state: DescriptorState::Public,
            options: DatabaseOptions::default(),
        }))
    }

    fn collection(
        &mut self,
        _db: &DatabaseDescriptor,
        name: &str,
    ) -> ExecResult<Option<CollectionDescriptor>> {
        Ok(Some(CollectionDescriptor {
            id: 10,
            database_id: 1,
            name: name.into(),
            kind: CollectionKind::Document,
            version: 1,
            state: DescriptorState::Public,
            shard_key: ShardKey {
                strategy: ShardStrategy::Hashed,
                fields: vec!["_id".into()],
            },
            options: CollectionOptions::default(),
        }))
    }

    fn indexes(&mut self, _coll: &CollectionDescriptor) -> ExecResult<Vec<IndexDescriptor>> {
        let index = |id, name: &str, fields| IndexDescriptor {
            id,
            database_id: 1,
            collection_id: 10,
            name: name.into(),
            kind: IndexKind::Secondary,
            fields,
            unique: false,
            sparse: false,
            partial: None,
            hidden: false,
            scope: IndexScope::Global,
            state: IndexState::Public,
            origin: IndexOrigin::Manual,
            version: 1,
            include: Vec::new(),
            multikey: false,
            created_at_ms: 0,
        };
        let status = || IndexField::asc("status");
        Ok(vec![
            index(100, "by_status", vec![status()]),
            index(
                101,
                "status_created",
                vec![status(), IndexField::desc("createdAt")],
            ),
        ])
    }
}

/// The statements of BM-PLAN-01: a lookup, a filtered and sorted page, an aggregation.
const STATEMENTS: [(&str, &str); 3] = [
    ("point", "FROM orders WHERE _id = $id"),
    (
        "page",
        "FROM orders WHERE status = $status AND total >= 100 AND total < 5000 \
         SELECT _id, total, customer.name AS name ORDER BY createdAt DESC LIMIT 50",
    ),
    (
        "group",
        "FROM orders WHERE status = $status AND createdAt >= $from \
         GROUP BY region SELECT region, count(*) AS n, sum(total) AS total ORDER BY total DESC",
    ),
];

fn plan(text: &str, params: &Params) -> Result<(), String> {
    let statement = parse_statement(text).map_err(|e| e.to_string())?;
    let mut catalog = Catalog;
    let bound = Binder {
        catalog: &mut catalog,
        session_db: "shop",
        params,
    }
    .bind(&statement)
    .map_err(|e| e.into_error().to_string())?;
    let BoundStatement::Query(query) = &bound else {
        return Err(format!("not a query: {text}"));
    };
    let physical = plan_query(query, &RuleBasedChooser).map_err(|e| e.to_string())?;
    black_box(&physical);
    Ok(())
}

fn time(
    clock: &dyn Clock,
    batches: u32,
    mut op: impl FnMut() -> Result<(), String>,
) -> Result<Latency, String> {
    let mut samples: Vec<Duration> = Vec::with_capacity(batches as usize);
    for n in 0..batches + batches / 10 {
        let begun = clock.monotonic();
        for _ in 0..BATCH {
            op()?;
        }
        let took = clock.monotonic().saturating_sub(begun);
        if n >= batches / 10 {
            samples.push(took / BATCH);
        }
    }
    Ok(summarize(samples))
}

/// Runs `workload` on this thread.
///
/// # Errors
/// A document or a statement the code under test refuses.
pub fn run(clock: &dyn Clock, workload: &Workload) -> Result<RunResult, String> {
    let mut operations = BTreeMap::new();
    let mut document_bytes = None;
    match workload.kind {
        Kind::Rdoc => {
            let d = document();
            let bytes = rdoc::encode(&d).map_err(|e| e.to_string())?;
            document_bytes = Some(bytes.len());
            let encode = time(clock, workload.batches, || {
                black_box(rdoc::encode(black_box(&d)).map_err(|e| e.to_string())?);
                Ok(())
            })?;
            let decode = time(clock, workload.batches, || {
                black_box(rdoc::decode(black_box(&bytes)).map_err(|e| e.to_string())?);
                Ok(())
            })?;
            operations.insert("encode".to_owned(), encode);
            operations.insert("decode".to_owned(), decode);
        }
        Kind::Plan => {
            let params = Params::new()
                .with("id", Value::Int64(1))
                .with("status", Value::String("paid".into()))
                .with("from", Value::DateTime(1_790_000_000_000));
            for (name, text) in STATEMENTS {
                let latency = time(clock, workload.batches, || plan(black_box(text), &params))?;
                operations.insert(name.to_owned(), latency);
            }
        }
    }
    Ok(RunResult {
        workload: workload.clone(),
        batch: BATCH,
        document_bytes,
        operations,
    })
}

#[cfg(test)]
mod tests {
    use rustegon_sim_api::SystemClock;

    use super::*;

    /// The document is the one of the data set (12 fields, about 1 KiB, decoded as it was) and
    /// every statement of BM-PLAN-01 plans.
    #[test]
    fn the_measured_operations_do_what_they_say() {
        let d = document();
        let bytes = rdoc::encode(&d).unwrap();
        assert_eq!(d.iter().count(), 12);
        assert!((960..=1088).contains(&bytes.len()), "{}", bytes.len());
        assert_eq!(rdoc::decode(&bytes).unwrap(), d);
        for (kind, operations) in [(Kind::Rdoc, 2), (Kind::Plan, STATEMENTS.len())] {
            let w = Workload {
                id: "x".into(),
                kind,
                batches: 2,
            };
            let r = run(&SystemClock::new(), &w).unwrap();
            assert_eq!(r.operations.len(), operations);
            assert!(r.operations.values().all(|l| l.count == 2));
        }
    }
}
