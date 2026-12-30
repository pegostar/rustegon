// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `ChangeStreamService` end to end over TLS (M8a; FR-CDC-001…005, PD-311, PD-313): `Watch`
//! with filters, images, resolved checkpoints at the requested interval (TC-CDC-004 over gRPC)
//! and resumption; subscriptions created, consumed with acknowledgements, resumed without
//! redelivery, listed and deleted. Lane CS: RGQL `CREATE CHANGE SUBSCRIPTION` (TC-CDC-014),
//! `reason: "ttl"` on the wire (TC-TTL-008) and the `rustegon_cdc_*` metrics (TC-CDC-016).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::many_single_char_names,
    clippy::similar_names,
    // Checkpoint intervals are measured in real time against a real server (ADR-029 covers
    // the code under test, not this observer).
    clippy::disallowed_methods,
    clippy::too_many_lines
)]

mod common;

use std::time::{Duration, Instant};

use common::{Harness, base_flags, bearer};
use rustegon_doc::{Document, Value, rdoc};
use rustegon_proto::{
    status::error_detail_of,
    v1::{
        self as pb, change_stream_service_client::ChangeStreamServiceClient, consume_request,
        document_service_client::DocumentServiceClient, query_service_client::QueryServiceClient,
        schema_service_client::SchemaServiceClient, watch_response,
    },
};
use rustegon_server::{metrics, services::DataPlaneConfig};
use tokio::sync::mpsc;

use tonic::{
    Request, Streaming,
    codegen::tokio_stream::wrappers::ReceiverStream,
    metadata::{Ascii, MetadataValue},
    service::{Interceptor, interceptor::InterceptedService},
    transport::Channel,
};

const DB: &str = "shop";

#[derive(Clone)]
struct Auth(MetadataValue<Ascii>);

impl Interceptor for Auth {
    fn call(&mut self, mut r: Request<()>) -> Result<Request<()>, tonic::Status> {
        r.metadata_mut().insert("authorization", self.0.clone());
        Ok(r)
    }
}

type Ch = InterceptedService<Channel, Auth>;

struct Clients {
    cdc: ChangeStreamServiceClient<Ch>,
    doc: DocumentServiceClient<Ch>,
    query: QueryServiceClient<Ch>,
}

async fn start() -> (Harness, Clients) {
    let h = Harness::start_full(base_flags(), true, Some(DataPlaneConfig::default()), None).await;
    // These tests read their own writes back at once: no resolved-timestamp lag (the default
    // of 3 s, PD-335, is covered in rustegon-sim `cdc_followups.rs`).
    h.engine.set_cdc_lag(Duration::ZERO);
    let conn = h.channel().await;
    let token = conn.admin_token().await;
    let auth = Auth(MetadataValue::try_from(bearer(&token)).unwrap());
    let ch = conn.channel;
    let mut schema = SchemaServiceClient::with_interceptor(ch.clone(), auth.clone());
    schema
        .create_database(pb::CreateDatabaseRequest {
            name: DB.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let c = Clients {
        cdc: ChangeStreamServiceClient::with_interceptor(ch.clone(), auth.clone()),
        doc: DocumentServiceClient::with_interceptor(ch.clone(), auth.clone()),
        query: QueryServiceClient::with_interceptor(ch, auth),
    };
    (h, c)
}

async fn insert(c: &mut Clients, coll: &str, id: i64, status: &str) {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    d.insert("status", Value::String(status.into()));
    c.doc
        .insert(pb::InsertRequest {
            database: DB.into(),
            collection: coll.into(),
            documents: vec![pb::Document {
                rdoc: rdoc::encode(&d).unwrap(),
            }],
            ..Default::default()
        })
        .await
        .unwrap();
}

fn id_of(e: &pb::ChangeEvent) -> i64 {
    let v = rdoc::decode_value(&e.key.as_ref().unwrap().rdoc_value).unwrap();
    match v {
        Value::Int64(i) => i,
        other => panic!("{other:?}"),
    }
}

/// Reads items until `done` holds or 20 s passed.
async fn read_until(
    s: &mut Streaming<pb::WatchResponse>,
    mut done: impl FnMut(&[pb::WatchResponse]) -> bool,
) -> Vec<(Instant, pb::WatchResponse)> {
    let start = Instant::now();
    let mut got = Vec::new();
    let mut items = Vec::new();
    while !done(&items) {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "stream stalled: {items:?}"
        );
        let item = tokio::time::timeout(Duration::from_secs(20), s.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        items.push(item.clone());
        got.push((Instant::now(), item));
    }
    got
}

fn events(items: &[pb::WatchResponse]) -> Vec<&pb::ChangeEvent> {
    items
        .iter()
        .filter_map(|i| match &i.item {
            Some(watch_response::Item::Event(e)) => Some(e),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn tc_cdc_004_watch_over_grpc_with_filters_images_checkpoints_and_resume() {
    let (h, mut c) = start().await;
    insert(&mut c, "a", 0, "new").await;
    let watch = |filter: &str, token: Vec<u8>| pb::WatchRequest {
        scope: Some(pb::ChangeScope {
            database: DB.into(),
            collection: "a".into(),
        }),
        filter: filter.into(),
        full_document: true,
        full_document_before_change: false,
        resume_token: token,
        resolved_interval_ms: 200,
        max_events_per_poll: 0,
    };
    // From now: the earlier insert is not delivered.
    let mut s = c
        .cdc
        .watch(watch("", Vec::new()))
        .await
        .unwrap()
        .into_inner();
    insert(&mut c, "a", 1, "new").await;
    insert(&mut c, "a", 2, "paid").await;
    insert(&mut c, "b", 3, "paid").await;
    let got = read_until(&mut s, |items| events(items).len() >= 2).await;
    let items: Vec<pb::WatchResponse> = got.iter().map(|(_, i)| i.clone()).collect();
    let evs = events(&items);
    assert_eq!(evs.iter().map(|e| id_of(e)).collect::<Vec<_>>(), vec![1, 2]);
    assert!(
        evs.iter()
            .all(|e| e.op == "insert" && e.full_document.is_some())
    );
    assert!(evs.iter().all(|e| e.full_document_before_change.is_none()));
    let token = evs[0].resume_token.clone();
    // Checkpoints keep coming while idle, at the requested interval (FR-CDC-004).
    let idle = read_until(&mut s, |items| {
        items
            .iter()
            .filter(|i| matches!(i.item, Some(watch_response::Item::Resolved(_))))
            .count()
            >= 6
    })
    .await;
    let times: Vec<Instant> = idle
        .iter()
        .filter(|(_, i)| matches!(i.item, Some(watch_response::Item::Resolved(_))))
        .map(|(t, _)| *t)
        .collect();
    for w in times.windows(2) {
        assert!(
            w[1] - w[0] < Duration::from_secs(1),
            "checkpoint gap {:?}",
            w[1] - w[0]
        );
    }
    drop(s);
    // Resume after the first event: exactly the second one comes.
    let mut r = c.cdc.watch(watch("", token)).await.unwrap().into_inner();
    let again = read_until(&mut r, |items| {
        items
            .iter()
            .any(|i| matches!(i.item, Some(watch_response::Item::Resolved(_))))
    })
    .await;
    let items: Vec<pb::WatchResponse> = again.into_iter().map(|(_, i)| i).collect();
    assert_eq!(
        events(&items).iter().map(|e| id_of(e)).collect::<Vec<_>>(),
        vec![2]
    );
    // A filter over the event document, from the start of the history.
    let start = pb::WatchRequest {
        resume_token: rustegon_cdc::Position::resolved(rustegon_mvcc::Timestamp::MIN).encode(),
        ..watch("fullDocument.status = 'paid'", Vec::new())
    };
    let mut f = c.cdc.watch(start).await.unwrap().into_inner();
    let paid = read_until(&mut f, |items| !events(items).is_empty()).await;
    let items: Vec<pb::WatchResponse> = paid.into_iter().map(|(_, i)| i).collect();
    assert_eq!(
        events(&items).iter().map(|e| id_of(e)).collect::<Vec<_>>(),
        vec![2]
    );
    // Errors surface before the stream starts.
    for (req, code) in [
        (watch("op = ", Vec::new()), 1010),
        (watch("", vec![9, 9]), 1001),
        (
            pb::WatchRequest {
                scope: Some(pb::ChangeScope {
                    database: DB.into(),
                    collection: "missing".into(),
                }),
                ..watch("", Vec::new())
            },
            1030,
        ),
    ] {
        let err = c.cdc.watch(req).await.unwrap_err();
        assert_eq!(error_detail_of(&err).unwrap().code, code, "{err:?}");
    }
    h.stop().await;
}

#[tokio::test]
async fn tc_cdc_005_subscription_consumed_over_grpc_with_acks_and_no_redelivery() {
    let (h, mut c) = start().await;
    insert(&mut c, "a", 0, "x").await;
    let spec = pb::SubscriptionSpec {
        name: "subs".into(),
        scope: Some(pb::ChangeScope {
            database: DB.into(),
            collection: "a".into(),
        }),
        full_document: true,
        mode: pb::SubscriptionMode::Single.into(),
        ack_timeout_ms: 30_000,
        batch_max: 10,
        ..Default::default()
    };
    let created = c
        .cdc
        .create_subscription(pb::CreateSubscriptionRequest {
            spec: Some(spec.clone()),
            start_from: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(created.subscription.unwrap().frontiers.len(), 1);
    let err = c
        .cdc
        .create_subscription(pb::CreateSubscriptionRequest {
            spec: Some(spec),
            start_from: Vec::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(error_detail_of(&err).unwrap().code, 1031);
    for id in 1..=3 {
        insert(&mut c, "a", id, "x").await;
    }
    // Consume: the batch holds the three inserts after the creation; acknowledge it.
    let consume = |c: &mut Clients| {
        let (tx, rx) = mpsc::channel(8);
        let mut client = c.cdc.clone();
        async move {
            tx.send(pb::ConsumeRequest {
                msg: Some(consume_request::Msg::Start(pb::ConsumeStart {
                    name: "subs".into(),
                })),
            })
            .await
            .unwrap();
            let stream = client
                .consume(ReceiverStream::new(rx))
                .await
                .unwrap()
                .into_inner();
            (tx, stream)
        }
    };
    let (tx, mut stream) = consume(&mut c).await;
    let batch = tokio::time::timeout(Duration::from_secs(20), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        batch.events.iter().map(id_of).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    tx.send(pb::ConsumeRequest {
        msg: Some(consume_request::Msg::Ack(pb::ConsumeAck {
            batch_id: batch.batch_id,
        })),
    })
    .await
    .unwrap();
    // The frontier shows in the listing past the batch's last event once the ack is processed
    // (an idle partition then follows the reader to its resolved position).
    let last = rustegon_cdc::Position::decode(&batch.events[2].resume_token).unwrap();
    let start = Instant::now();
    loop {
        let list = c
            .cdc
            .list_subscriptions(pb::ListSubscriptionsRequest {})
            .await
            .unwrap()
            .into_inner();
        let f = &list.subscriptions[0].frontiers[0];
        let pos = rustegon_cdc::Position::decode(f).unwrap();
        if !pos.precedes(last.ts, last.key.as_deref().unwrap()) {
            break;
        }
        if start.elapsed() > Duration::from_secs(20) {
            let tail = tokio::time::timeout(Duration::from_secs(2), stream.message()).await;
            panic!("ack never persisted: {pos:?}, stream: {tail:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(tx);
    drop(stream);
    // A new worker gets only what came after the acknowledged batch.
    insert(&mut c, "a", 4, "x").await;
    let (tx2, mut stream2) = consume(&mut c).await;
    let next = tokio::time::timeout(Duration::from_secs(20), stream2.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(next.events.iter().map(id_of).collect::<Vec<_>>(), vec![4]);
    drop(tx2);
    drop(stream2);
    let deleted = c
        .cdc
        .delete_subscription(pb::DeleteSubscriptionRequest {
            name: "subs".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(deleted.deleted);
    let err = c
        .cdc
        .delete_subscription(pb::DeleteSubscriptionRequest {
            name: "subs".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(error_detail_of(&err).unwrap().code, 1030);
    h.stop().await;
}

/// Runs one RGQL statement to its end.
async fn execute(c: &mut Clients, rgql: &str) -> Result<(), tonic::Status> {
    let mut stream = c
        .query
        .execute(pb::ExecuteRequest {
            database: DB.into(),
            query: Some(pb::execute_request::Query::Rgql(rgql.into())),
            ..Default::default()
        })
        .await?
        .into_inner();
    while stream.message().await?.is_some() {}
    Ok(())
}

/// The value of an unlabelled sample of `/metrics`, if present.
fn sample(text: &str, name: &str) -> Option<f64> {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .map(|v| v.parse().unwrap())
}

/// TC-CDC-014 (PD-336), TC-TTL-008 (PD-337) and TC-CDC-016 (PD-339) over gRPC: a subscription
/// created with RGQL is the durable subscription of `CreateSubscription`; a TTL delete reaches
/// its worker with `reason: "ttl"`; `/metrics` reports streams, workers, events, the unacked
/// batch, the resolved lag and the protected timestamp's age.
#[tokio::test]
async fn tc_cdc_014_statement_ttl_reason_and_metrics_over_grpc() {
    let (h, mut c) = start().await;
    execute(&mut c, "CREATE COLLECTION s WITH (ttl = true)")
        .await
        .unwrap();
    let before = metrics::render(&h.services).await;
    assert_eq!(sample(&before, "rustegon_cdc_subscriptions"), Some(0.0));
    assert_eq!(sample(&before, "rustegon_cdc_open_streams"), Some(0.0));
    assert_eq!(
        sample(&before, "rustegon_cdc_events_delivered_total"),
        Some(0.0)
    );
    for absent in [
        "rustegon_cdc_resolved_lag_seconds",
        "rustegon_cdc_protected_timestamp_age_seconds",
        "rustegon_gc_protected_timestamp_age_seconds",
    ] {
        assert!(
            before.contains(&format!("# TYPE {absent} gauge")),
            "{absent}"
        );
        assert_eq!(sample(&before, absent), None, "{absent}");
    }
    // ADR-048: an unexpired protected timestamp shows its age; released, no sample.
    let t = h.engine.consistent_timestamp().unwrap();
    let held = h
        .engine
        .protect_timestamp(t, "backup_job", "metrics", Duration::from_secs(3600))
        .unwrap();
    let protected = metrics::render(&h.services).await;
    let age = sample(&protected, "rustegon_gc_protected_timestamp_age_seconds").unwrap();
    assert!((0.0..60.0).contains(&age), "{age}");
    assert!(h.engine.release_protection(&held.id).unwrap());
    let released = metrics::render(&h.services).await;
    assert_eq!(
        sample(&released, "rustegon_gc_protected_timestamp_age_seconds"),
        None
    );

    execute(
        &mut c,
        "CREATE CHANGE SUBSCRIPTION ttl_deletes ON s WHERE reason = 'ttl'",
    )
    .await
    .unwrap();
    let list = c
        .cdc
        .list_subscriptions(pb::ListSubscriptionsRequest {})
        .await
        .unwrap()
        .into_inner()
        .subscriptions;
    assert_eq!(list.len(), 1);
    let spec = list[0].spec.clone().unwrap();
    assert_eq!(spec.name, "ttl_deletes");
    assert_eq!(
        spec.scope,
        Some(pb::ChangeScope {
            database: DB.into(),
            collection: "s".into(),
        })
    );
    assert_eq!(spec.mode, i32::from(pb::SubscriptionMode::Single));
    assert_eq!(
        (spec.partitions, spec.ack_timeout_ms, spec.batch_max),
        (1, 60_000, 4096)
    );
    assert!(spec.filter.contains("reason"), "{}", spec.filter);
    // The same name through either surface is taken (RGN-1031); a missing collection is
    // RGN-1030.
    let taken = execute(&mut c, "CREATE CHANGE SUBSCRIPTION ttl_deletes ON s")
        .await
        .unwrap_err();
    assert_eq!(error_detail_of(&taken).unwrap().code, 1031);
    let missing = execute(&mut c, "CREATE CHANGE SUBSCRIPTION other ON nothing_here")
        .await
        .unwrap_err();
    assert_eq!(error_detail_of(&missing).unwrap().code, 1030);

    // Document 1 expires and is swept; document 2 is deleted by the client.
    let now_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    for (id, expires) in [(1, Some(now_ms + 300)), (2, None)] {
        let mut d = Document::new();
        d.insert("_id", Value::Int64(id));
        if let Some(at) = expires {
            d.insert("_expiresAt", Value::DateTime(at));
        }
        h.engine.insert(DB, "s", &d).unwrap();
    }
    h.engine.delete(DB, "s", &Value::Int64(2)).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(h.engine.ttl_sweep(usize::MAX).unwrap().deleted, 1);

    // A plain stream from the subscription's start sees both deletes with their reasons.
    let mut watch = c
        .cdc
        .watch(pb::WatchRequest {
            scope: spec.scope.clone(),
            filter: "op = 'delete'".into(),
            resume_token: list[0].frontiers[0].clone(),
            resolved_interval_ms: 200,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let got = read_until(&mut watch, |items| events(items).len() >= 2).await;
    let items: Vec<pb::WatchResponse> = got.into_iter().map(|(_, i)| i).collect();
    let mut reasons: Vec<(i64, String)> = events(&items)
        .iter()
        .map(|e| (id_of(e), e.reason.clone()))
        .collect();
    reasons.sort();
    assert_eq!(reasons, [(1, "ttl".to_owned()), (2, "user".to_owned())]);

    // The subscription's worker gets the TTL delete only.
    let (tx, rx) = mpsc::channel(8);
    tx.send(pb::ConsumeRequest {
        msg: Some(consume_request::Msg::Start(pb::ConsumeStart {
            name: "ttl_deletes".into(),
        })),
    })
    .await
    .unwrap();
    let mut stream = c
        .cdc
        .consume(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let batch = tokio::time::timeout(Duration::from_secs(20), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(batch.events.len(), 1);
    assert_eq!(
        (
            id_of(&batch.events[0]),
            batch.events[0].op.as_str(),
            batch.events[0].reason.as_str()
        ),
        (1, "delete", "ttl")
    );

    // Metrics with one open stream and one worker holding an unacknowledged batch.
    let text = metrics::render(&h.services).await;
    for (name, expected) in [
        ("rustegon_cdc_open_streams", 1.0),
        ("rustegon_cdc_subscriptions", 1.0),
        ("rustegon_cdc_subscription_workers", 1.0),
        ("rustegon_cdc_subscription_unacked_batches", 1.0),
        ("rustegon_cdc_subscription_queued_events", 0.0),
        // Two events on the stream, one in the batch.
        ("rustegon_cdc_events_delivered_total", 3.0),
    ] {
        assert_eq!(sample(&text, name), Some(expected), "{name}:\n{text}");
    }
    let lag = sample(&text, "rustegon_cdc_resolved_lag_seconds").unwrap();
    assert!((0.0..5.0).contains(&lag), "resolved lag {lag}");
    let age = sample(&text, "rustegon_cdc_protected_timestamp_age_seconds").unwrap();
    assert!((0.3..60.0).contains(&age), "protected timestamp age {age}");
    assert!(
        !text.contains("ttl_deletes"),
        "a subscription name became a label"
    );

    // The stream closes: its task ends at its next checkpoint.
    drop(watch);
    let started = Instant::now();
    while sample(
        &metrics::render(&h.services).await,
        "rustegon_cdc_open_streams",
    ) != Some(0.0)
    {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "stream still counted"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(tx);
    drop(stream);
    h.stop().await;
}
