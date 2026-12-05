// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Change streams and data subscriptions (`ChangeStreamService`; data-model.md §9,
//! FR-CDC-001…005, PD-356).
//!
//! - [`ChangeStream`] ([`Collection::watch`](crate::Collection::watch),
//!   [`Database::watch`](crate::Database::watch), [`Client::watch`](crate::Client::watch)): the
//!   committed changes of the scope in commit order, from now or after a resume token. The
//!   stream is open on the server when `watch` returns, so a later write is delivered. The
//!   server's resolved checkpoints are not surfaced; they advance
//!   [`resume_token`](ChangeStream::resume_token).
//! - Subscriptions ([`Client::create_subscription`](crate::Client::create_subscription), …):
//!   named, durable positions consumed in batches by [`SubscriptionConsumer`]; an acknowledged
//!   batch is never delivered again, an unacknowledged one is delivered again (to this or
//!   another consumer) after the acknowledgement timeout or when its consumer closes.
//!
//! Streams are not resumed automatically: after a failure (also `RGN-3001`/`RGN-3002`), open a
//! new stream with `resume_after` = the last [`resume_token`](ChangeStream::resume_token).
//! The calls are not transactional and are refused on transaction handles.

use std::time::Duration;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::{
    codec::{Document, Value, rdoc},
    collection::HlcTimestamp,
    error::{Error, Result},
    pb::{self, change_stream_service_client::ChangeStreamServiceClient},
    transport::{Attempt, CallSpec, Executor, Failure, MAX_MESSAGE_SIZE, OpKind, unary},
};

/// Acknowledgements buffered between [`SubscriptionConsumer::ack`] and the call.
const ACK_BUFFER: usize = 16;
/// Longest wait of [`SubscriptionConsumer::close`] for the server to end the call.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Options of a change stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchOptions {
    /// RGQL predicate over the event document, e.g. `op = 'update' AND fullDocument.status =
    /// 'paid'` (data-model.md §9).
    pub filter: Option<String>,
    /// Deliver the document after the change (`insert`, `update`).
    pub full_document: bool,
    /// Deliver the document before the change (`update`, `delete`).
    pub full_document_before_change: bool,
    /// Resume after this token; `None`: from now.
    pub resume_after: Option<Vec<u8>>,
    /// Checkpoint interval (`None`: the server's default, 1 s; at most 60 s).
    pub resolved_interval: Option<Duration>,
}

/// A committed change of one document.
#[derive(Debug, Clone, PartialEq)]
pub struct ChangeEvent {
    /// `insert`, `update` or `delete`.
    pub operation: String,
    /// Database.
    pub database: String,
    /// Collection.
    pub collection: String,
    /// The document's `_id`.
    pub id: Value,
    /// Commit timestamp of the change.
    pub commit_timestamp: HlcTimestamp,
    /// `update`: the fields set, with their new values.
    pub updated_fields: Option<Document>,
    /// `update`: the paths removed.
    pub removed_fields: Vec<String>,
    /// The document after the change, when asked for.
    pub full_document: Option<Document>,
    /// The document before the change, when asked for.
    pub full_document_before_change: Option<Document>,
    /// `user`, or `ttl` for a document deleted by expiry.
    pub reason: String,
    /// Resumes after this event.
    pub resume_token: Vec<u8>,
}

fn event_of(e: pb::ChangeEvent) -> Result<ChangeEvent> {
    let doc = |d: Option<pb::Document>| -> Result<Option<Document>> {
        d.map(|d| Ok(rdoc::decode(&d.rdoc)?)).transpose()
    };
    let ts = e.commit_ts.unwrap_or_default();
    let (updated_fields, removed_fields) = match e.update_description {
        Some(u) => (doc(u.updated)?, u.removed),
        None => (None, Vec::new()),
    };
    Ok(ChangeEvent {
        operation: e.op,
        database: e.database,
        collection: e.collection,
        id: match e.key {
            Some(v) => rdoc::decode_value(&v.rdoc_value)?,
            None => Value::Null,
        },
        commit_timestamp: HlcTimestamp {
            wall_nanos: ts.wall_ns,
            logical: ts.logical,
        },
        updated_fields,
        removed_fields,
        full_document: doc(e.full_document)?,
        full_document_before_change: doc(e.full_document_before_change)?,
        reason: e.reason,
        resume_token: e.resume_token,
    })
}

fn client(a: &Attempt) -> ChangeStreamServiceClient<tonic::transport::Channel> {
    ChangeStreamServiceClient::new(a.channel.clone())
        .max_decoding_message_size(MAX_MESSAGE_SIZE)
        .max_encoding_message_size(MAX_MESSAGE_SIZE)
}

/// A running change stream; read with [`next`](Self::next). Dropping it cancels the call.
pub struct ChangeStream {
    inner: Option<tonic::Streaming<pb::WatchResponse>>,
    token: Vec<u8>,
}

impl std::fmt::Debug for ChangeStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeStream")
            .field("open", &self.inner.is_some())
            .finish_non_exhaustive()
    }
}

impl ChangeStream {
    pub(crate) async fn open(
        exec: &Executor,
        database: &str,
        collection: &str,
        o: WatchOptions,
    ) -> Result<Self> {
        let token = o.resume_after.clone().unwrap_or_default();
        let req = pb::WatchRequest {
            scope: Some(pb::ChangeScope {
                database: database.to_owned(),
                collection: collection.to_owned(),
            }),
            filter: o.filter.unwrap_or_default(),
            full_document: o.full_document,
            full_document_before_change: o.full_document_before_change,
            resume_token: token.clone(),
            resolved_interval_ms: o
                .resolved_interval
                .map_or(0, |d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
            max_events_per_poll: 0,
        };
        // Opening is idempotent (nothing was delivered yet), so it is retried like a read.
        let inner = exec
            .run(CallSpec::of(OpKind::Read), |a: Attempt| {
                let req = req.clone();
                async move {
                    client(&a)
                        .watch(a.stream_request(req))
                        .await
                        .map_err(Failure::from)
                }
            })
            .await?;
        Ok(Self {
            inner: Some(inner),
            token,
        })
    }

    /// The next change; `None` when the server ended the stream. Waits as long as it takes.
    ///
    /// # Errors
    /// The error that ended the stream (`RGN-1032` for an expired token, transport errors…),
    /// or an invalid-state error after [`close`](Self::close).
    pub async fn next(&mut self) -> Result<Option<ChangeEvent>> {
        let Some(inner) = self.inner.as_mut() else {
            return Err(Error::closed("the change stream"));
        };
        loop {
            match inner.message().await {
                Ok(Some(pb::WatchResponse { item: Some(item) })) => match item {
                    pb::watch_response::Item::Event(e) => {
                        let e = event_of(e)?;
                        self.token.clone_from(&e.resume_token);
                        return Ok(Some(e));
                    }
                    pb::watch_response::Item::Resolved(r) => self.token = r.resume_token,
                },
                Ok(Some(_)) => {}
                Ok(None) => return Ok(None),
                Err(status) => return Err(Error::from_status(&status)),
            }
        }
    }

    /// The token to resume after: that of the last event [`next`](Self::next) returned, or of a
    /// later checkpoint it passed over. Empty before the first one of a stream opened "now".
    #[must_use]
    pub fn resume_token(&self) -> &[u8] {
        &self.token
    }

    /// Ends the stream (cancels the call). Idempotent.
    pub fn close(&mut self) {
        self.inner = None;
    }
}

/// Definition of a subscription ([`Client::create_subscription`](crate::Client::create_subscription)).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionOptions {
    /// Database of the scope; `None`: the whole cluster.
    pub database: Option<String>,
    /// Collection of the scope; `None`: the whole database.
    pub collection: Option<String>,
    /// RGQL predicate over the event document.
    pub filter: Option<String>,
    /// Deliver the document after the change.
    pub full_document: bool,
    /// Deliver the document before the change.
    pub full_document_before_change: bool,
    /// `Some(n)`: `concurrent` mode with `n` partitions (0 = the server's default, 8), several
    /// consumers at a time, order kept per document. `None`: `single` mode, total order.
    pub concurrent_partitions: Option<u32>,
    /// Time before an unacknowledged batch is delivered again (`None`: 60 s).
    pub ack_timeout: Option<Duration>,
    /// Events per batch (`None`: 4096, the maximum).
    pub batch_max: Option<u32>,
    /// Start after this resume token; `None`: from now.
    pub start_after: Option<Vec<u8>>,
}

/// A subscription as the server stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionInfo {
    /// Name.
    pub name: String,
    /// Database of the scope (`None`: the cluster).
    pub database: Option<String>,
    /// Collection of the scope (`None`: the database).
    pub collection: Option<String>,
    /// Filter.
    pub filter: Option<String>,
    /// Delivers the document after the change.
    pub full_document: bool,
    /// Delivers the document before the change.
    pub full_document_before_change: bool,
    /// `concurrent` mode (else `single`).
    pub concurrent: bool,
    /// Partitions (1 in `single` mode).
    pub partitions: u32,
    /// Acknowledgement timeout.
    pub ack_timeout: Duration,
    /// Events per batch.
    pub batch_max: u32,
    /// The acknowledged position of each partition, as resume tokens.
    pub frontiers: Vec<Vec<u8>>,
    /// Creation time, Unix milliseconds.
    pub created_at_ms: i64,
}

fn info_of(i: pb::SubscriptionInfo) -> SubscriptionInfo {
    let s = i.spec.unwrap_or_default();
    let scope = s.scope.unwrap_or_default();
    let text = |t: String| (!t.is_empty()).then_some(t);
    SubscriptionInfo {
        name: s.name,
        database: text(scope.database),
        collection: text(scope.collection),
        filter: text(s.filter),
        full_document: s.full_document,
        full_document_before_change: s.full_document_before_change,
        concurrent: s.mode == i32::from(pb::SubscriptionMode::Concurrent),
        partitions: s.partitions,
        ack_timeout: Duration::from_millis(u64::from(s.ack_timeout_ms)),
        batch_max: s.batch_max,
        frontiers: i.frontiers,
        created_at_ms: i.created_at_ms,
    }
}

pub(crate) async fn create_subscription(
    exec: &Executor,
    name: &str,
    o: SubscriptionOptions,
) -> Result<SubscriptionInfo> {
    let req = pb::CreateSubscriptionRequest {
        spec: Some(pb::SubscriptionSpec {
            name: name.to_owned(),
            scope: Some(pb::ChangeScope {
                database: o.database.unwrap_or_default(),
                collection: o.collection.unwrap_or_default(),
            }),
            filter: o.filter.unwrap_or_default(),
            full_document: o.full_document,
            full_document_before_change: o.full_document_before_change,
            mode: match o.concurrent_partitions {
                Some(_) => pb::SubscriptionMode::Concurrent,
                None => pb::SubscriptionMode::Single,
            }
            .into(),
            partitions: o.concurrent_partitions.unwrap_or(0),
            ack_timeout_ms: o
                .ack_timeout
                .map_or(0, |d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
            batch_max: o.batch_max.unwrap_or(0),
        }),
        start_from: o.start_after.unwrap_or_default(),
    };
    // DDL: never retried alone (a lost reply would turn into RGN-1031).
    let r = unary!(
        exec,
        CallSpec::of(OpKind::NoRetry),
        change_stream_service_client::ChangeStreamServiceClient,
        create_subscription,
        req
    )?;
    Ok(info_of(r.subscription.unwrap_or_default()))
}

pub(crate) async fn delete_subscription(exec: &Executor, name: &str) -> Result<bool> {
    let req = pb::DeleteSubscriptionRequest {
        name: name.to_owned(),
    };
    let r = unary!(
        exec,
        CallSpec::of(OpKind::NoRetry),
        change_stream_service_client::ChangeStreamServiceClient,
        delete_subscription,
        req
    )?;
    Ok(r.deleted)
}

pub(crate) async fn list_subscriptions(exec: &Executor) -> Result<Vec<SubscriptionInfo>> {
    let r = unary!(
        exec,
        CallSpec::of(OpKind::Read),
        change_stream_service_client::ChangeStreamServiceClient,
        list_subscriptions,
        pb::ListSubscriptionsRequest {}
    )?;
    Ok(r.subscriptions.into_iter().map(info_of).collect())
}

/// A batch of a subscription; acknowledge it with [`SubscriptionConsumer::ack`].
#[derive(Debug, Clone, PartialEq)]
pub struct ChangeBatch {
    /// Batch id (the same when the batch is delivered again).
    pub id: u64,
    /// The events, at most the subscription's `batch_max`.
    pub events: Vec<ChangeEvent>,
}

/// A worker attached to a subscription ([`Client::consume`](crate::Client::consume)).
/// Dropping it detaches the worker; its unacknowledged batch goes to another one.
pub struct SubscriptionConsumer {
    inner: Option<(
        mpsc::Sender<pb::ConsumeRequest>,
        tonic::Streaming<pb::ConsumeResponse>,
    )>,
}

impl std::fmt::Debug for SubscriptionConsumer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubscriptionConsumer")
            .field("open", &self.inner.is_some())
            .finish_non_exhaustive()
    }
}

impl SubscriptionConsumer {
    pub(crate) async fn open(exec: &Executor, name: &str) -> Result<Self> {
        let start = pb::ConsumeRequest {
            msg: Some(pb::consume_request::Msg::Start(pb::ConsumeStart {
                name: name.to_owned(),
            })),
        };
        // Never retried alone: each attempt attaches a worker.
        let mut sender = None;
        let responses = exec
            .run(CallSpec::of(OpKind::NoRetry), |a: Attempt| {
                let (tx, rx) = mpsc::channel(ACK_BUFFER);
                // Cannot fail: the channel is empty and its receiver alive.
                let _ = tx.try_send(start.clone());
                sender = Some(tx);
                async move {
                    client(&a)
                        .consume(a.stream_request(ReceiverStream::new(rx)))
                        .await
                        .map_err(Failure::from)
                }
            })
            .await?;
        let sender = sender.ok_or_else(|| Error::closed("the subscription consumer"))?;
        Ok(Self {
            inner: Some((sender, responses)),
        })
    }

    /// The next batch; `None` when the server ended the stream. Waits as long as it takes.
    ///
    /// # Errors
    /// The error that ended the stream, or an invalid-state error after
    /// [`close`](Self::close).
    pub async fn next(&mut self) -> Result<Option<ChangeBatch>> {
        let Some((_, responses)) = self.inner.as_mut() else {
            return Err(Error::closed("the subscription consumer"));
        };
        match responses.message().await {
            Ok(Some(r)) => Ok(Some(ChangeBatch {
                id: r.batch_id,
                events: r.events.into_iter().map(event_of).collect::<Result<_>>()?,
            })),
            Ok(None) => Ok(None),
            Err(status) => Err(Error::from_status(&status)),
        }
    }

    /// Acknowledges `batch`: it is never delivered again. The acknowledgement is sent in order
    /// on the call; a failure of the call shows on the next [`next`](Self::next).
    ///
    /// # Errors
    /// An invalid-state error after [`close`](Self::close) or once the call ended.
    pub async fn ack(&mut self, batch: &ChangeBatch) -> Result<()> {
        let Some((sender, _)) = self.inner.as_ref() else {
            return Err(Error::closed("the subscription consumer"));
        };
        let ack = pb::ConsumeRequest {
            msg: Some(pb::consume_request::Msg::Ack(pb::ConsumeAck {
                batch_id: batch.id,
            })),
        };
        sender
            .send(ack)
            .await
            .map_err(|_| Error::closed("the subscription consumer"))
    }

    /// Detaches the worker. Idempotent. The request stream is ended and the server's end of
    /// the call awaited (at most 5 s), so every acknowledgement sent before is
    /// applied; batches that arrive meanwhile are dropped (unacknowledged: delivered again).
    pub async fn close(&mut self) {
        let Some((sender, mut responses)) = self.inner.take() else {
            return;
        };
        drop(sender);
        let drain = async { while let Ok(Some(_)) = responses.message().await {} };
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, drain).await;
    }
}
