// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! gRPC adapter of [`crate::services::change_stream::ChangeStreamService`] (FR-CDC-001…005,
//! `change_stream.proto`): request conversion, events and checkpoints as protos, and the pump
//! of `Consume` acknowledgements into the service's channel.

use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use rustegon_cdc::{
    ChangeEvent, Position, StreamItem,
    subscription::{Batch, Mode, SubscriptionRecord},
};
use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::Timestamp;
use rustegon_proto::v1::{
    self as pb, change_stream_service_server, consume_request, watch_response,
};
use tokio::sync::mpsc;
use tonic::{Request, Response, Status, Streaming, codegen::tokio_stream::Stream};

use super::{
    convert::{document_to_proto, value_to_proto},
    data::DataGrpc,
    metadata::{context_from_request, respond, status_of},
};
use crate::services::change_stream::{
    TaskStream, WatchInput, WatchItem, scope_of, subscription_spec,
};

/// `rustegon.v1.ChangeStreamService` over the data services.
#[derive(Debug, Clone)]
pub struct ChangeStreamGrpc(pub(crate) DataGrpc);

fn hlc(ts: Timestamp) -> pb::HlcTimestamp {
    pb::HlcTimestamp {
        wall_ns: ts.wall,
        logical: ts.logical,
    }
}

fn token(bytes: &[u8]) -> Result<Option<Position>, Error> {
    if bytes.is_empty() {
        Ok(None)
    } else {
        Position::decode(bytes).map(Some)
    }
}

fn opt_text(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

/// A change event as its proto, with the requested images.
///
/// # Errors
/// Document codec errors (none for stored documents).
pub fn event_to_proto(e: &ChangeEvent, full: bool, before: bool) -> Result<pb::ChangeEvent, Error> {
    let image = |want: bool, d: Option<&rustegon_doc::Document>| -> Result<_, Error> {
        match d {
            Some(d) if want => document_to_proto(d).map(Some),
            _ => Ok(None),
        }
    };
    Ok(pb::ChangeEvent {
        op: e.op.as_str().to_owned(),
        database: e.db.clone(),
        collection: e.coll.clone(),
        key: Some(value_to_proto(&e.id)?),
        commit_ts: Some(hlc(e.commit_ts)),
        update_description: e
            .update
            .as_ref()
            .map(|u| -> Result<_, Error> {
                Ok(pb::UpdateDescription {
                    updated: Some(document_to_proto(&u.updated)?),
                    removed: u.removed.clone(),
                    truncated_arrays: Vec::new(),
                })
            })
            .transpose()?,
        full_document: image(full, e.full_document.as_ref())?,
        full_document_before_change: image(before, e.before.as_ref())?,
        reason: e.reason.as_str().to_owned(),
        resume_token: e.position().encode(),
    })
}

fn watch_item_to_proto(w: WatchItem) -> Result<pb::WatchResponse, Error> {
    let item = match w.item {
        StreamItem::Change(e) => {
            watch_response::Item::Event(event_to_proto(&e, w.full_document, w.before)?)
        }
        StreamItem::Resolved { ts, position } => {
            watch_response::Item::Resolved(pb::ResolvedCheckpoint {
                resolved_ts: Some(hlc(ts)),
                resume_token: position.encode(),
            })
        }
    };
    Ok(pb::WatchResponse { item: Some(item) })
}

#[allow(clippy::needless_pass_by_value)] // The `fn(T)` shape of `MappedStream::map`.
fn batch_to_proto(b: Batch) -> Result<pb::ConsumeResponse, Error> {
    Ok(pb::ConsumeResponse {
        batch_id: b.id,
        events: b
            .events
            .iter()
            .map(|e| event_to_proto(e, b.full_document, b.before))
            .collect::<Result<_, _>>()?,
    })
}

fn info_to_proto(r: &SubscriptionRecord) -> pb::SubscriptionInfo {
    let s = &r.spec;
    let (database, collection) = match &s.scope {
        rustegon_cdc::Scope::Cluster => (String::new(), String::new()),
        rustegon_cdc::Scope::Database(d) => (d.clone(), String::new()),
        rustegon_cdc::Scope::Collection(d, c) => (d.clone(), c.clone()),
    };
    let (mode, partitions) = match s.mode {
        Mode::Single => (pb::SubscriptionMode::Single, 1),
        Mode::Concurrent { partitions } => (pb::SubscriptionMode::Concurrent, partitions),
    };
    pb::SubscriptionInfo {
        spec: Some(pb::SubscriptionSpec {
            name: s.name.clone(),
            scope: Some(pb::ChangeScope {
                database,
                collection,
            }),
            filter: s.filter.clone().unwrap_or_default(),
            full_document: s.full_document,
            full_document_before_change: s.before,
            mode: mode.into(),
            partitions: u32::from(partitions),
            ack_timeout_ms: u32::try_from(s.ack_timeout.as_millis()).unwrap_or(u32::MAX),
            batch_max: u32::try_from(s.batch_max).unwrap_or(u32::MAX),
        }),
        frontiers: r.frontiers.iter().map(Position::encode).collect(),
        created_at_ms: r.created_at_ms,
    }
}

/// A server stream mapping a task's items to protos.
pub struct MappedStream<T, P> {
    inner: TaskStream<T>,
    map: fn(T) -> Result<P, Error>,
    trace_id: String,
}

impl<T, P> Stream for MappedStream<T, P> {
    type Item = Result<P, Status>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_next(cx).map(|item| {
            item.map(|r| {
                r.and_then(this.map)
                    .map_err(|e| status_of(&e, &this.trace_id))
            })
        })
    }
}

impl<T, P> Unpin for MappedStream<T, P> {}

#[tonic::async_trait]
impl change_stream_service_server::ChangeStreamService for ChangeStreamGrpc {
    type WatchStream = MappedStream<WatchItem, pb::WatchResponse>;
    type ConsumeStream = MappedStream<Batch, pb::ConsumeResponse>;

    async fn watch(
        &self,
        request: Request<pb::WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let trace_id = ctx.trace_id_hex();
        let r = request.into_inner();
        let svc = &self.0.data()?.change_stream;
        let result = async {
            let scope = r.scope.unwrap_or_default();
            let input = WatchInput {
                scope: scope_of(scope.database, scope.collection)?,
                filter: opt_text(r.filter),
                full_document: r.full_document,
                before: r.full_document_before_change,
                resume: token(&r.resume_token)?,
                resolved_interval: (r.resolved_interval_ms != 0)
                    .then(|| Duration::from_millis(u64::from(r.resolved_interval_ms))),
                max_events: (r.max_events_per_poll != 0)
                    .then(|| usize::try_from(r.max_events_per_poll).unwrap_or(usize::MAX)),
            };
            svc.watch(&ctx, input).await
        }
        .await;
        match result {
            Ok(inner) => Ok(respond(
                MappedStream {
                    inner,
                    map: watch_item_to_proto,
                    trace_id,
                },
                self.0.trailers(&ctx),
            )),
            Err(e) => Err(status_of(&e, &trace_id)),
        }
    }

    async fn create_subscription(
        &self,
        request: Request<pb::CreateSubscriptionRequest>,
    ) -> Result<Response<pb::CreateSubscriptionResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let trace_id = ctx.trace_id_hex();
        let r = request.into_inner();
        let svc = &self.0.data()?.change_stream;
        let result = async {
            let s = r.spec.unwrap_or_default();
            let scope = s.scope.unwrap_or_default();
            let mode = pb::SubscriptionMode::try_from(s.mode).map_err(|_| {
                Error::new(ErrorCode::InvalidArgument, "unknown subscription mode")
                    .with_detail("field", "mode")
            })?;
            let spec = subscription_spec(
                s.name,
                scope_of(scope.database, scope.collection)?,
                opt_text(s.filter),
                s.full_document,
                s.full_document_before_change,
                mode == pb::SubscriptionMode::Concurrent,
                s.partitions,
                s.ack_timeout_ms,
                s.batch_max,
            )?;
            svc.create_subscription(&ctx, spec, token(&r.start_from)?)
                .await
        }
        .await;
        match result {
            Ok(rec) => Ok(respond(
                pb::CreateSubscriptionResponse {
                    subscription: Some(info_to_proto(&rec)),
                },
                self.0.trailers(&ctx),
            )),
            Err(e) => Err(status_of(&e, &trace_id)),
        }
    }

    async fn delete_subscription(
        &self,
        request: Request<pb::DeleteSubscriptionRequest>,
    ) -> Result<Response<pb::DeleteSubscriptionResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let trace_id = ctx.trace_id_hex();
        let name = request.into_inner().name;
        match self
            .0
            .data()?
            .change_stream
            .delete_subscription(&ctx, &name)
            .await
        {
            Ok(deleted) => Ok(respond(
                pb::DeleteSubscriptionResponse { deleted },
                self.0.trailers(&ctx),
            )),
            Err(e) => Err(status_of(&e, &trace_id)),
        }
    }

    async fn list_subscriptions(
        &self,
        request: Request<pb::ListSubscriptionsRequest>,
    ) -> Result<Response<pb::ListSubscriptionsResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let trace_id = ctx.trace_id_hex();
        match self.0.data()?.change_stream.list_subscriptions(&ctx).await {
            Ok(list) => Ok(respond(
                pb::ListSubscriptionsResponse {
                    subscriptions: list.iter().map(info_to_proto).collect(),
                },
                self.0.trailers(&ctx),
            )),
            Err(e) => Err(status_of(&e, &trace_id)),
        }
    }

    async fn consume(
        &self,
        request: Request<Streaming<pb::ConsumeRequest>>,
    ) -> Result<Response<Self::ConsumeStream>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let trace_id = ctx.trace_id_hex();
        let svc = self.0.data()?.change_stream.clone();
        let mut stream = request.into_inner();
        let malformed =
            |msg: &str| Error::new(ErrorCode::InvalidArgument, msg).with_detail("field", "msg");
        let result = async {
            let name = match stream.message().await {
                Ok(Some(pb::ConsumeRequest {
                    msg: Some(consume_request::Msg::Start(s)),
                })) => s.name,
                Ok(_) => return Err(malformed("the first message must be ConsumeStart")),
                Err(status) => {
                    return Err(Error::new(
                        ErrorCode::Cancelled,
                        format!("the request stream failed: {}", status.message()),
                    ));
                }
            };
            let (tx, rx) = mpsc::channel(64);
            // Acknowledgements flow into the service; the end of the client stream (or an
            // error) closes the channel, which detaches the worker.
            tokio::spawn(async move {
                loop {
                    let item = match stream.message().await {
                        Ok(Some(pb::ConsumeRequest {
                            msg: Some(consume_request::Msg::Ack(a)),
                        })) => Ok(a.batch_id),
                        Ok(None) | Err(_) => break,
                        Ok(Some(_)) => {
                            Err(malformed("every message after the first must be an ack"))
                        }
                    };
                    let stop = item.is_err();
                    if tx.send(item).await.is_err() || stop {
                        break;
                    }
                }
            });
            svc.consume(&ctx, &name, rx).await
        }
        .await;
        match result {
            Ok(inner) => Ok(respond(
                MappedStream {
                    inner,
                    map: batch_to_proto,
                    trace_id,
                },
                self.0.trailers(&ctx),
            )),
            Err(e) => Err(status_of(&e, &trace_id)),
        }
    }
}
