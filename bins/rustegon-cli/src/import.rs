// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon import` (FR-BLK-002, bulk-import.md §7): loads a file into a collection through
//! the fast path, `ImportService.Import`: nothing is visible until the end, then everything at
//! once; any failure leaves nothing behind.
//!
//! Input formats, by extension (the server never parses CSV or BSON, §1):
//! - `.ndjson` / `.jsonl`: one extended-JSON document per line (blank lines skipped);
//! - `.json`: one extended-JSON array of documents;
//! - `.csv`: RFC 4180, a header row of field names; a cell that reads as a JSON number,
//!   `true`, `false` or `null` takes that type, any other cell is a string, an empty cell
//!   leaves the field out.
//!
//! Documents without `_id` get a generated objectId. `--replace-empty` imports into an existing
//! empty collection (same options and indexes); without it the collection must not exist and
//! is created with default options. When the server refuses the fast path because the target
//! is not empty, PITR archiving is on or the node is in cluster mode, `--fallback-bulk` loads
//! the file with `NON_ATOMIC` bulk inserts instead (chunks commit as they go: not atomic).
//!
//! `--presplit N` (distributed-architecture.md §4 "Manual", PD-575 (a), PD-602) cuts the
//! collection into N ranges before anything is loaded, so a bulk load spreads over the
//! cluster's leaseholders from its first document instead of waiting for size and load splits:
//! the CLI creates the collection (`CREATE COLLECTION`, unless `--replace-empty`), runs `ALTER
//! COLLECTION … SPLIT AT` with the N−1 `hash_bucket` starts spread evenly over the 65 536
//! `hash16` buckets, or — when the server answers `not_hashed` (a range-sharded collection) —
//! at the N-quantiles of the file's `_id` values, then loads into the now existing empty
//! collection. On a single node (`RGN-2009 single_node`) it prints a notice and loads without
//! splitting. A collection that already holds documents is split all the same (splits are
//! harmless); the load is then refused as without `--presplit` unless `--fallback-bulk`.
//! Unlike a plain import, a failure after the creation leaves the empty, split collection
//! behind: rerun with `--replace-empty`.

use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use clap::Args;
use rustegon_doc::{
    Document, Value,
    json::{parse_document, parse_value},
    keyenc::{Direction, encode_element},
    rdoc,
};
use rustegon_proto::{
    status::error_detail_of,
    v1::{
        BulkAtomicMode, BulkInsert, BulkOperation, BulkWriteRequest, ExecuteRequest, ImportBatch,
        ImportHeader, ImportRequest, ImportTarget, bulk_operation,
        document_service_client::DocumentServiceClient, execute_request::Query, import_request,
        import_service_client::ImportServiceClient, query_service_client::QueryServiceClient,
    },
};
use rustegon_sim_api::{Clock, SystemClock};
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;

use crate::{
    client::{Client, ConnArgs},
    output::{CliError, CliResult, fail, io_err, out},
};

/// Documents per `ImportBatch` message.
const BATCH_DOCS: usize = 1000;
/// `RDoc` bytes per `ImportBatch` message (the server accepts up to 4 MiB).
const BATCH_BYTES: usize = 2 << 20;
/// Inserts per `BulkWrite` call of the fallback.
const BULK_DOCS: usize = 1000;
/// How long the fallback retries one `BulkWrite` call refused with a retryable error.
const BULK_RETRY_BUDGET: Duration = Duration::from_secs(30);
/// First and largest pause between those retries (doubling).
const BULK_RETRY_FIRST_PAUSE: Duration = Duration::from_millis(100);
const BULK_RETRY_MAX_PAUSE: Duration = Duration::from_secs(2);

/// `rustegon import`.
#[derive(Debug, Args)]
pub struct ImportArgs {
    #[command(flatten)]
    conn: ConnArgs,
    /// Database (must exist).
    #[arg(long)]
    db: String,
    /// Collection.
    #[arg(long)]
    collection: String,
    /// Input file: `.ndjson`/`.jsonl`, `.json` (an array) or `.csv`.
    file: PathBuf,
    /// Import into an existing empty collection, keeping its options and indexes.
    #[arg(long)]
    replace_empty: bool,
    /// When the fast path is refused (target not empty, PITR archiving, cluster mode), load
    /// the file with non-atomic bulk inserts instead.
    #[arg(long)]
    fallback_bulk: bool,
    /// Split the collection into N ranges before loading (cluster mode): even `hash16` buckets
    /// for a hashed collection, the `_id` quantiles of the file for a range-sharded one. A
    /// notice and no split on a single node.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=65536))]
    presplit: Option<u32>,
}

/// Runs `rustegon import`.
///
/// # Errors
/// File, parse, connection and server errors.
pub fn run_import(args: &ImportArgs) -> CliResult<()> {
    // Parse errors are found before anything is sent.
    let format = Format::of(&args.file)?;
    let client = Client::connect(&args.conn)?;
    let result = (|| {
        let replace_empty = match args.presplit {
            Some(n) if n > 1 => {
                presplit(&client, args, format, n)?;
                // The collection exists now (module docs).
                true
            }
            _ => args.replace_empty,
        };
        load(&client, args, format, replace_empty)
    })();
    client.close();
    result
}

fn load(client: &Client, args: &ImportArgs, format: Format, replace_empty: bool) -> CliResult<()> {
    fast(client, args, format, replace_empty).or_else(|e| match e {
        Outcome::Refused(status) if args.fallback_bulk => {
            out(&format!(
                "fast path refused ({}); falling back to non-atomic bulk inserts",
                crate::output::status_text(&status)
            ))?;
            bulk(client, args, format)
        }
        Outcome::Refused(status) => Err(status.into()),
        Outcome::Failed(e) => Err(e),
    })
}

/// The `reason` detail of a server error.
fn reason(status: &tonic::Status) -> Option<String> {
    error_detail_of(status).and_then(|d| d.details.get("reason").cloned())
}

/// `` `name` `` (query-language.md §2: backtick-quoted, `` ` `` doubled).
fn ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

/// Runs one RGQL statement and drains its answer.
fn execute(
    client: &Client,
    database: &str,
    statement: String,
    params: &[Value],
) -> Result<(), tonic::Status> {
    let mut encoded = std::collections::HashMap::new();
    for (i, v) in params.iter().enumerate() {
        let rdoc_value = rdoc::encode_value(v)
            .map_err(|e| tonic::Status::invalid_argument(format!("_id: {e}")))?;
        encoded.insert(
            (i + 1).to_string(),
            rustegon_proto::v1::Value { rdoc_value },
        );
    }
    let request = client.request(ExecuteRequest {
        database: database.to_owned(),
        query: Some(Query::Rgql(statement)),
        params: encoded.into_iter().collect(),
        ..ExecuteRequest::default()
    });
    let mut svc = QueryServiceClient::new(client.channel());
    client.call(async move {
        let mut stream = svc.execute(request).await?.into_inner();
        while stream.message().await?.is_some() {}
        Ok(())
    })
}

/// `--presplit n` (module docs).
fn presplit(client: &Client, args: &ImportArgs, format: Format, n: u32) -> CliResult<()> {
    let coll = format!("{}.{}", ident(&args.db), ident(&args.collection));
    if !args.replace_empty {
        // Refused (RGN-1031) when it exists, like the import's own CREATE target.
        execute(client, &args.db, format!("CREATE COLLECTION {coll}"), &[])?;
    }
    let points: Vec<String> = hash_buckets(n)
        .map(|b| format!("(hash_bucket({b}))"))
        .collect();
    let split = |points: &[String], params: &[Value]| {
        execute(
            client,
            &args.db,
            format!("ALTER COLLECTION {coll} SPLIT AT {}", points.join(", ")),
            params,
        )
    };
    let done = match split(&points, &[]) {
        Err(status) if reason(&status).as_deref() == Some("not_hashed") => {
            let ids = id_quantiles(&args.file, format, n)?;
            if ids.is_empty() {
                return out("presplit skipped: fewer than two _id values in the file");
            }
            let points: Vec<String> = (1..=ids.len()).map(|i| format!("(${i})")).collect();
            let count = ids.len();
            split(&points, &ids).map(|()| (count, "_id quantiles"))
        }
        r => r.map(|()| (points.len(), "hash buckets")),
    };
    match done {
        Ok((count, at)) => out(&format!(
            "presplit {}.{}\tranges={}\tat={at}",
            args.db,
            args.collection,
            count + 1
        )),
        Err(status) if reason(&status).as_deref() == Some("single_node") => {
            out("presplit skipped: a single node holds one range (RGN-2009 single_node)")
        }
        Err(status) => Err(status.into()),
    }
}

/// The N−1 `hash16` bucket starts that cut the 65 536 buckets into N even ranges.
fn hash_buckets(n: u32) -> impl Iterator<Item = u64> {
    (1..u64::from(n)).map(move |i| i * 65_536 / u64::from(n))
}

/// The `_id` values that cut the file's documents into `n` ranges of about the same count, in
/// key order (a range-sharded collection orders documents by the `_id` key encoding);
/// documents without `_id` are left out (the server generates theirs).
///
/// shortcut: holds every `_id` of the file in memory; sample when files outgrow memory.
fn id_quantiles(path: &Path, format: Format, n: u32) -> CliResult<Vec<Value>> {
    let mut ids: Vec<(Vec<u8>, Value)> = Vec::new();
    for_each_document(path, format, |mut doc| {
        if let Some(id) = doc.remove("_id") {
            let mut key = Vec::new();
            encode_element(&mut key, Some(&id), Direction::Ascending)
                .map_err(|e| CliError(format!("_id {id:?}: {e}")))?;
            ids.push((key, id));
        }
        Ok(())
    })?;
    ids.sort_by(|a, b| a.0.cmp(&b.0));
    ids.dedup_by(|a, b| a.0 == b.0);
    let len = ids.len() as u64;
    let mut picks: Vec<usize> = (1..u64::from(n))
        .filter_map(|i| usize::try_from(i * len / u64::from(n)).ok())
        // The first id would split off an empty range below it.
        .filter(|&i| i > 0)
        .collect();
    picks.dedup();
    Ok(picks.into_iter().map(|i| ids[i].1.clone()).collect())
}

/// Why the fast path did not complete.
enum Outcome {
    /// A refusal the fallback handles (module docs).
    Refused(tonic::Status),
    /// Anything else.
    Failed(CliError),
}

impl From<CliError> for Outcome {
    fn from(e: CliError) -> Self {
        Self::Failed(e)
    }
}

/// Whether `status` is a refusal `--fallback-bulk` handles.
fn fallback_applies(status: &tonic::Status) -> bool {
    let Some(detail) = error_detail_of(status) else {
        return false;
    };
    let reason = detail.details.get("reason").map(String::as_str);
    matches!(
        (detail.code, reason),
        (1031, Some("not_empty" | "pitr_archiving")) | (2009, Some("cluster_mode"))
    )
}

fn fast(
    client: &Client,
    args: &ImportArgs,
    format: Format,
    replace_empty: bool,
) -> Result<(), Outcome> {
    let (tx, rx) = tokio::sync::mpsc::channel::<ImportRequest>(4);
    let mut svc = ImportServiceClient::new(client.channel());
    let request = client.request(ReceiverStream::new(rx));
    let call = client.spawn(async move { svc.import(request).await });
    let push = |msg| {
        tx.blocking_send(ImportRequest { msg: Some(msg) })
            .map_err(|_| CliError("the server ended the import early".into()))
    };
    let pushed = (|| {
        push(import_request::Msg::Header(ImportHeader {
            database: args.db.clone(),
            collection: args.collection.clone(),
            target: if replace_empty {
                ImportTarget::ReplaceEmpty
            } else {
                ImportTarget::Create
            }
            .into(),
            spec: None,
            generate_ids: true,
            skip_validation: false,
        }))?;
        let mut batch = Vec::new();
        let mut bytes = 0usize;
        for_each_document(&args.file, format, |doc| {
            let encoded = rdoc::encode(&doc).map_err(|e| CliError(format!("document: {e}")))?;
            bytes += encoded.len();
            batch.push(encoded);
            if batch.len() >= BATCH_DOCS || bytes >= BATCH_BYTES {
                bytes = 0;
                push(import_request::Msg::Batch(ImportBatch {
                    documents: std::mem::take(&mut batch),
                }))?;
            }
            Ok(())
        })?;
        if !batch.is_empty() {
            push(import_request::Msg::Batch(ImportBatch { documents: batch }))?;
        }
        Ok::<(), CliError>(())
    })();
    // Closing the request stream tells the server the input is complete: it publishes.
    drop(tx);
    let response = client
        .call(call)
        .map_err(|_| CliError("the import task failed".into()))?;
    // The server's answer explains an early end better than the local send error.
    let summary = match response {
        Ok(r) => r.into_inner(),
        Err(status) if fallback_applies(&status) => return Err(Outcome::Refused(status)),
        Err(status) => return Err(Outcome::Failed(status.into())),
    };
    pushed?;
    let at = summary.visible_at.map_or_else(
        || "-".to_owned(),
        |t| format!("{}.{}", t.wall_ns, t.logical),
    );
    out(&format!(
        "imported {}.{}\tdocuments={}\tbytes={}\tvisible_at={at}",
        args.db, args.collection, summary.documents, summary.bytes
    ))?;
    Ok(())
}

fn bulk(client: &Client, args: &ImportArgs, format: Format) -> CliResult<()> {
    let mut svc = DocumentServiceClient::new(client.channel());
    let clock = SystemClock::new();
    let mut inserted = 0u64;
    let mut send = |docs: Vec<Vec<u8>>| -> CliResult<()> {
        let mut rest = docs.as_slice();
        let started = clock.monotonic();
        let mut pause = BULK_RETRY_FIRST_PAUSE;
        loop {
            let request = BulkWriteRequest {
                database: args.db.clone(),
                collection: args.collection.clone(),
                operations: rest
                    .iter()
                    .map(|rdoc| BulkOperation {
                        op: Some(bulk_operation::Op::Insert(BulkInsert {
                            document: Some(rustegon_proto::v1::Document { rdoc: rdoc.clone() }),
                        })),
                    })
                    .collect(),
                ordered: true,
                atomic: BulkAtomicMode::NonAtomic.into(),
                ..BulkWriteRequest::default()
            };
            let response = client
                .call(svc.bulk_write(client.request(request)))?
                .into_inner();
            // Ordered NON_ATOMIC: the chunks before the first failure committed and a failed
            // chunk rolled back whole (document.rs `bulk_chunks`), so `inserted` documents of
            // `rest` are in and the others are not.
            let done = usize::try_from(response.inserted)
                .unwrap_or(usize::MAX)
                .min(rest.len());
            inserted += done as u64;
            rest = &rest[done..];
            let Some(e) = response.errors.first() else {
                return Ok(());
            };
            // A retryable refusal (a range electing its leader, a lease moving) wrote nothing;
            // an unknown outcome (RGN-2006) is never retryable, so nothing is inserted twice.
            let retryable = e.error.as_ref().is_some_and(|d| d.retryable);
            if !retryable || clock.monotonic().saturating_sub(started) >= BULK_RETRY_BUDGET {
                return fail(format!(
                    "bulk insert failed after {inserted} documents: {}",
                    e.message
                ));
            }
            client.sleep(&clock, pause);
            pause = (pause * 2).min(BULK_RETRY_MAX_PAUSE);
        }
    };
    let mut chunk = Vec::with_capacity(BULK_DOCS);
    for_each_document(&args.file, format, |doc| {
        // The fast path generates missing ids on the server; inserts do the same.
        chunk.push(rdoc::encode(&doc).map_err(|e| CliError(format!("document: {e}")))?);
        if chunk.len() >= BULK_DOCS {
            send(std::mem::take(&mut chunk))?;
        }
        Ok(())
    })?;
    if !chunk.is_empty() {
        send(chunk)?;
    }
    out(&format!(
        "inserted {}.{}\tdocuments={inserted}\t(non-atomic)",
        args.db, args.collection
    ))
}

/// Input format (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Ndjson,
    JsonArray,
    Csv,
}

impl Format {
    fn of(path: &Path) -> CliResult<Self> {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("ndjson" | "jsonl") => Ok(Self::Ndjson),
            Some("json") => Ok(Self::JsonArray),
            Some("csv") => Ok(Self::Csv),
            _ => fail(format!(
                "{}: unknown input format (expected .ndjson, .jsonl, .json or .csv)",
                path.display()
            )),
        }
    }
}

fn parse_err(path: &Path, line: u64, e: impl std::fmt::Display) -> CliError {
    CliError(format!("{}:{line}: {e}", path.display()))
}

/// Calls `f` with every document of `path`, in file order.
fn for_each_document(
    path: &Path,
    format: Format,
    mut f: impl FnMut(Document) -> CliResult<()>,
) -> CliResult<()> {
    let file = File::open(path).map_err(|e| io_err(path.display().to_string(), &e))?;
    let mut reader = BufReader::new(file);
    match format {
        Format::Ndjson => {
            let mut line = String::new();
            let mut n = 0u64;
            loop {
                line.clear();
                let read = reader
                    .read_line(&mut line)
                    .map_err(|e| io_err(path.display().to_string(), &e))?;
                if read == 0 {
                    return Ok(());
                }
                n += 1;
                if line.trim().is_empty() {
                    continue;
                }
                f(parse_document(line.trim_end()).map_err(|e| parse_err(path, n, e))?)?;
            }
        }
        Format::JsonArray => {
            let mut text = String::new();
            reader
                .read_to_string(&mut text)
                .map_err(|e| io_err(path.display().to_string(), &e))?;
            let Value::Array(items) = parse_value(&text).map_err(|e| parse_err(path, 1, e))? else {
                return fail(format!(
                    "{}: expected a JSON array of documents",
                    path.display()
                ));
            };
            for (i, item) in items.into_iter().enumerate() {
                let Value::Object(doc) = item else {
                    return fail(format!("{}: element {i} is not a document", path.display()));
                };
                f(doc)?;
            }
            Ok(())
        }
        Format::Csv => {
            let mut records = CsvRecords { reader, line: 0 };
            let Some(header) = records.next_record(path)? else {
                return Ok(());
            };
            while let Some(cells) = records.next_record(path)? {
                if cells.len() != header.len() {
                    return Err(parse_err(
                        path,
                        records.line,
                        format!("{} cells, the header has {}", cells.len(), header.len()),
                    ));
                }
                let mut doc = Document::new();
                for (name, cell) in header.iter().zip(cells) {
                    if let Some(v) = csv_value(cell) {
                        doc.insert(name.as_str(), v);
                    }
                }
                f(doc)?;
            }
            Ok(())
        }
    }
}

/// A CSV cell's value (module docs): `None` for an empty cell.
fn csv_value(cell: String) -> Option<Value> {
    if cell.is_empty() {
        return None;
    }
    match parse_value(&cell) {
        Ok(v @ (Value::Int64(_) | Value::Float64(_) | Value::Bool(_) | Value::Null)) => Some(v),
        _ => Some(Value::String(cell)),
    }
}

/// RFC 4180 records of a CSV file (quoted cells may hold commas, quotes and line breaks).
struct CsvRecords<R> {
    reader: R,
    line: u64,
}

impl<R: BufRead> CsvRecords<R> {
    fn next_record(&mut self, path: &Path) -> CliResult<Option<Vec<String>>> {
        let mut cells = Vec::new();
        let mut cell = String::new();
        let mut quoted = false;
        let mut started = false;
        let mut line = String::new();
        loop {
            line.clear();
            let read = self
                .reader
                .read_line(&mut line)
                .map_err(|e| io_err(path.display().to_string(), &e))?;
            if read == 0 {
                if quoted {
                    return Err(parse_err(path, self.line, "unterminated quoted cell"));
                }
                if !started {
                    return Ok(None);
                }
                cells.push(std::mem::take(&mut cell));
                return Ok(Some(cells));
            }
            self.line += 1;
            if !started && !quoted && line.trim().is_empty() {
                continue;
            }
            started = true;
            let mut chars = line.chars().peekable();
            while let Some(c) = chars.next() {
                match (quoted, c) {
                    (true, '"') if chars.peek() == Some(&'"') => {
                        chars.next();
                        cell.push('"');
                    }
                    (true, '"') => quoted = false,
                    (false, '"') if cell.is_empty() => quoted = true,
                    (false, ',') => cells.push(std::mem::take(&mut cell)),
                    (false, '\r' | '\n') => {}
                    (_, c) => cell.push(c),
                }
            }
            if !quoted {
                cells.push(std::mem::take(&mut cell));
                return Ok(Some(cells));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn tc_blk_002_csv_records_and_cell_types() {
        let text = "_id,name,qty,ok\n1,\"a, \"\"b\"\"\",2.5,true\n2,\"multi\nline\",,null\n";
        let mut records = CsvRecords {
            reader: text.as_bytes(),
            line: 0,
        };
        let path = Path::new("x.csv");
        assert_eq!(
            records.next_record(path).unwrap().unwrap(),
            ["_id", "name", "qty", "ok"]
        );
        assert_eq!(
            records.next_record(path).unwrap().unwrap(),
            ["1", "a, \"b\"", "2.5", "true"]
        );
        assert_eq!(
            records.next_record(path).unwrap().unwrap(),
            ["2", "multi\nline", "", "null"]
        );
        assert!(records.next_record(path).unwrap().is_none());
        assert_eq!(csv_value("1".into()), Some(Value::Int64(1)));
        assert_eq!(csv_value("abc".into()), Some(Value::String("abc".into())));
        assert_eq!(csv_value("007x".into()), Some(Value::String("007x".into())));
        assert_eq!(csv_value(String::new()), None);
    }

    /// `--presplit` points (PD-575 (a), PD-602): N−1 even bucket starts; the N-quantiles of the
    /// file's `_id` values in key order, without the first id, duplicates or missing ids.
    #[test]
    fn tc_shd_006_presplit_points() {
        assert_eq!(
            hash_buckets(4).collect::<Vec<_>>(),
            [16_384, 32_768, 49_152]
        );
        assert_eq!(hash_buckets(1).count(), 0);
        let all: Vec<u64> = hash_buckets(65_536).collect();
        assert_eq!((all.len(), all[0], all[65_534]), (65_535, 1, 65_535));

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ids.ndjson");
        // Out of order, a duplicate, a document without _id.
        let text = (0..8)
            .rev()
            .chain([3])
            .fold(String::from("{\"x\": 1}\n"), |t, id| {
                t + &format!("{{\"_id\": {id}}}\n")
            });
        std::fs::write(&file, text).unwrap();
        let ids = id_quantiles(&file, Format::Ndjson, 4).unwrap();
        assert_eq!(ids, [Value::Int64(2), Value::Int64(4), Value::Int64(6)]);
        // More ranges than distinct ids: every id but the first, once.
        let ids = id_quantiles(&file, Format::Ndjson, 100).unwrap();
        assert_eq!(ids.len(), 7);
        assert_eq!(ids[0], Value::Int64(1));
        assert_eq!(ident("a`b"), "`a``b`");
    }

    #[test]
    fn tc_blk_002_formats_by_extension() {
        assert_eq!(Format::of(Path::new("a.NDJSON")).unwrap(), Format::Ndjson);
        assert_eq!(Format::of(Path::new("a.json")).unwrap(), Format::JsonArray);
        assert_eq!(Format::of(Path::new("a.csv")).unwrap(), Format::Csv);
        assert!(Format::of(Path::new("a.bson")).is_err());
    }
}
