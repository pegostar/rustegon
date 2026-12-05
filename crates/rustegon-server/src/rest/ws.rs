// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The WebSocket `/api/v1/ws` (protocol.md §4.1; FR-CDC-001…004; PD-355): multiplexed JSON text
//! frames carrying change streams, one `ChangeStreamService.Watch` per subscribed topic.
//!
//! # Authorization
//! The upgrade request goes through the REST gate with the rule of `Watch`, so an
//! unauthenticated upgrade is refused (RGN-4001) before the protocol switches. A browser
//! attaches the session cookie to a cross-site WebSocket handshake and the handshake is a
//! `GET` (no `X-RGN-CSRF`), so a connection authenticated by the cookie must prove it can read
//! the CSRF token in its first frame (`csrf`), else it is closed. Every `subscribe` then
//! authenticates again from the handshake's credentials (a session that expired, was revoked
//! or logged out opens no new stream), is admitted by the gate rule, and is authorized by the
//! service on the topic's scope (`change_stream`), exactly as a gRPC `Watch` call. As on gRPC,
//! a stream that started keeps running until it ends or the connection closes.
//!
//! # Backpressure and disconnects
//! One task owns the socket. Each topic has a forwarding task that turns the items of its
//! watch into frames on a bounded queue ([`OUTBOUND_BUFFER`]); a slow client fills that queue,
//! then the service's bounded channel, and the watch task stops polling the engine: nothing is
//! buffered without bound and nothing is dropped. A client that takes no frame for
//! [`SEND_TIMEOUT`] is disconnected. When the connection ends (close frame, error, timeout)
//! the forwarding tasks are aborted, which drops their streams and stops the watch tasks. An
//! idle connection is pinged every [`PING_INTERVAL`], so a dead peer is noticed.

use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{
    Extension,
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade, rejection::WebSocketUpgradeRejection},
    },
    response::{IntoResponse, Response},
};
use http::{HeaderMap, Method};
use rustegon_cdc::{Scope, StreamItem};
use rustegon_common::{Error, ErrorCode};
use rustegon_sim_api::Clock;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::{sync::mpsc, task::JoinHandle};
use tonic::codegen::tokio_stream::StreamExt as _;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    ApiError, Ctx, ErrorBody, ErrorInfo, RestState,
    auth::{csrf_token, session_cookie},
    backup::HlcJson,
    change_stream::{ChangeEventJson, event_out, hlc_out, resume_token_in},
    context::{context_from_headers, trace_id_of},
    endpoints::rpc,
    gate,
    wire::token_out,
};
use crate::{
    ConnectionInfo,
    services::change_stream::{TaskStream, WatchInput, WatchItem, scope_of},
};

/// Largest client frame (a subscribe frame carries at most a filter and a resume token).
const MAX_FRAME_BYTES: usize = 64 * 1024;
/// Topics one connection may hold at a time.
const MAX_TOPICS: usize = 16;
/// Longest subscription id a client may choose.
const MAX_ID_LEN: usize = 64;
/// Frames queued between the forwarding tasks and the socket.
const OUTBOUND_BUFFER: usize = 64;
/// A client that takes no frame for this long is disconnected.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Ping interval of an idle connection (the keepalive of protocol.md §5.3).
const PING_INTERVAL: Duration = Duration::from_secs(30);
const TOPIC_PREFIX: &str = "changes:";

/// Routes of this module.
pub(super) fn routes() -> OpenApiRouter<RestState> {
    OpenApiRouter::new().routes(routes!(open_web_socket))
}

/// What a client frame asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum WsClientFrameType {
    /// Start the topic's stream under `id`.
    Subscribe,
    /// Stop the stream `id`.
    Unsubscribe,
}

/// Options of a `changes:` topic (the fields of `rustegon.v1.WatchRequest`).
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WsWatchOptions {
    /// RGQL predicate over the event document.
    #[serde(default)]
    pub filter: Option<String>,
    /// Include the document after the change.
    #[serde(default)]
    pub full_document: bool,
    /// Include the document before the change.
    #[serde(default)]
    pub full_document_before_change: bool,
    /// Resume after this token (base64url); absent: from now.
    #[serde(default)]
    pub resume_token: Option<String>,
    /// Checkpoint interval in milliseconds (default 1000, at most 60000).
    #[serde(default)]
    pub resolved_interval_ms: Option<u32>,
    /// Events per poll (default 1000, at most 4096).
    #[serde(default)]
    pub max_events_per_poll: Option<u32>,
}

/// A frame sent by the client (JSON text).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WsClientFrame {
    /// Client-chosen id of the stream on this connection (1–64 characters).
    pub id: String,
    /// The request.
    #[serde(rename = "type")]
    pub kind: WsClientFrameType,
    /// `subscribe`: `changes:{db}.{coll}`, `changes:{db}` or `changes:*` (the cluster).
    #[serde(default)]
    pub topic: Option<String>,
    /// `subscribe`: the topic's options.
    #[serde(default)]
    pub payload: Option<WsWatchOptions>,
    /// The session's CSRF token: required in the first frame of a connection authenticated
    /// by the session cookie.
    #[serde(default)]
    pub csrf: Option<String>,
}

/// What a server frame carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum WsServerFrameType {
    /// The stream `id` started.
    Subscribed,
    /// The stream `id` stopped on request.
    Unsubscribed,
    /// A change event or a resolved checkpoint of the stream `id`.
    Event,
    /// A refused frame, or the error that ended the stream `id`.
    Error,
}

/// A resolved checkpoint: every change up to `resolvedTs` was delivered.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WsResolvedCheckpoint {
    /// The resolved timestamp.
    pub resolved_ts: HlcJson,
    /// Resumes after the checkpoint (base64url).
    pub resume_token: String,
}

/// The payload of an `event` (exactly one of `event`, `resolved`) or `error` frame.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WsServerPayload {
    /// A change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<ChangeEventJson>,
    /// A checkpoint (also the idle heartbeat).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved: Option<WsResolvedCheckpoint>,
    /// The error (the REST error body's `error` member).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorInfo>,
}

/// A frame sent by the server (JSON text).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WsServerFrame {
    /// The stream the frame belongs to; absent for a frame that could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// What the frame carries.
    #[serde(rename = "type")]
    pub kind: WsServerFrameType,
    /// The stream's topic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// `event` and `error` frames.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<WsServerPayload>,
}

fn frame(
    id: Option<&str>,
    kind: WsServerFrameType,
    topic: Option<&str>,
    payload: Option<WsServerPayload>,
) -> String {
    let f = WsServerFrame {
        id: id.map(str::to_owned),
        kind,
        topic: topic.map(str::to_owned),
        payload,
    };
    // Plain structs of strings, numbers and already-serialized documents: cannot fail.
    serde_json::to_string(&f).unwrap_or_default()
}

fn error_frame(id: Option<&str>, topic: Option<&str>, error: &Error, trace_id: &str) -> String {
    let payload = WsServerPayload {
        error: Some(ErrorBody::of(error, trace_id).error),
        ..WsServerPayload::default()
    };
    frame(id, WsServerFrameType::Error, topic, Some(payload))
}

fn item_frame(id: &str, topic: &str, w: &WatchItem) -> Result<String, Error> {
    let payload = match &w.item {
        StreamItem::Change(e) => WsServerPayload {
            event: Some(event_out(e, w.full_document, w.before)?),
            ..WsServerPayload::default()
        },
        StreamItem::Resolved { ts, position } => WsServerPayload {
            resolved: Some(WsResolvedCheckpoint {
                resolved_ts: hlc_out(*ts),
                resume_token: token_out(&position.encode()),
            }),
            ..WsServerPayload::default()
        },
    };
    Ok(frame(
        Some(id),
        WsServerFrameType::Event,
        Some(topic),
        Some(payload),
    ))
}

fn invalid(field: &str, message: &str) -> Error {
    Error::new(ErrorCode::InvalidArgument, message).with_detail("field", field)
}

/// The scope a topic names: `changes:{db}.{coll}`, `changes:{db}`, `changes:*`. Database names
/// contain neither `.` nor `*`, so the first `.` separates the collection.
fn topic_scope(topic: &str) -> Result<Scope, Error> {
    let bad = || invalid("topic", "unknown topic");
    let rest = topic.strip_prefix(TOPIC_PREFIX).ok_or_else(bad)?;
    match rest.split_once('.') {
        _ if rest == "*" => Ok(Scope::Cluster),
        None if rest.is_empty() => Err(bad()),
        None => Ok(Scope::Database(rest.to_owned())),
        Some((_, "")) => Err(bad()),
        Some((db, coll)) => scope_of(db.to_owned(), coll.to_owned()),
    }
}

/// Opens the WebSocket (HTTP/1.1 upgrade): change streams as JSON text frames,
/// `WsClientFrame` from the client and `WsServerFrame` from the server (protocol.md §4.1).
#[utoipa::path(
    get,
    path = "/api/v1/ws",
    tag = "changeStreams",
    operation_id = "openWebSocket",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 101, description = "Switching protocols; a request that is not a WebSocket upgrade is RGN-1001."))
)]
async fn open_web_socket(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    conn: Option<Extension<ConnectionInfo>>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let Ok(upgrade) = upgrade else {
        let e = Error::new(
            ErrorCode::InvalidArgument,
            "this endpoint needs a WebSocket upgrade over HTTP/1.1",
        )
        .with_detail("header", "upgrade");
        return ApiError::on(&ctx)(e).into_response();
    };
    // Header credentials cannot be attached by another site; the cookie can (module docs).
    let csrf = if headers.contains_key(http::header::AUTHORIZATION) {
        None
    } else {
        session_cookie(&headers)
            .ok()
            .flatten()
            .map(|t| csrf_token(&t))
    };
    let session = Session {
        state,
        headers,
        conn: conn.map(|Extension(c)| c),
        csrf,
        topics: HashMap::new(),
    };
    upgrade
        .max_message_size(MAX_FRAME_BYTES)
        .max_frame_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| session.run(socket))
}

/// One connection: the handshake's credentials and its running topics.
struct Session {
    state: RestState,
    headers: HeaderMap,
    conn: Option<ConnectionInfo>,
    /// The CSRF token the first frame must carry; `None` once shown (or not needed).
    csrf: Option<String>,
    /// Forwarding task per subscription id (a finished task is a stream that ended).
    topics: HashMap<String, JoinHandle<()>>,
}

/// Sends `message`; `false` when the connection failed or the client took nothing in time.
async fn send(socket: &mut WebSocket, clock: &dyn Clock, message: Message) -> bool {
    tokio::select! {
        sent = socket.send(message) => sent.is_ok(),
        () = clock.sleep(SEND_TIMEOUT) => false,
    }
}

impl Session {
    async fn run(mut self, mut socket: WebSocket) {
        let (out, mut queued) = mpsc::channel::<String>(OUTBOUND_BUFFER);
        let clock = Arc::clone(&self.state.clock);
        loop {
            let alive = tokio::select! {
                received = socket.recv() => match received {
                    Some(Ok(Message::Text(text))) => {
                        let (reply, close) = self.handle(text.as_str(), &out).await;
                        send(&mut socket, clock.as_ref(), Message::Text(reply.into())).await
                            && !close
                    }
                    Some(Ok(Message::Binary(_))) => {
                        let e = invalid("frame", "frames must be JSON text");
                        let reply = error_frame(None, None, &e, &self.trace_id());
                        send(&mut socket, clock.as_ref(), Message::Text(reply.into())).await;
                        false
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => true,
                    Some(Ok(Message::Close(_)) | Err(_)) | None => false,
                },
                Some(text) = queued.recv() => {
                    send(&mut socket, clock.as_ref(), Message::Text(text.into())).await
                }
                () = clock.sleep(PING_INTERVAL) => {
                    send(&mut socket, clock.as_ref(), Message::Ping(Vec::new().into())).await
                }
            };
            if !alive {
                break;
            }
        }
        // Dropping the streams stops the watch tasks (module docs).
        for task in self.topics.values() {
            task.abort();
        }
    }

    fn trace_id(&self) -> String {
        trace_id_of(&self.headers, self.state.services.deps()).to_string()
    }

    /// Handles one client frame: the reply, and whether the connection must close after it.
    async fn handle(&mut self, text: &str, out: &mpsc::Sender<String>) -> (String, bool) {
        let Ok(f) = serde_json::from_str::<WsClientFrame>(text) else {
            // The frame is never quoted (it may carry a CSRF token).
            let e = invalid("frame", "malformed frame");
            return (error_frame(None, None, &e, &self.trace_id()), false);
        };
        let valid_id = !f.id.is_empty() && f.id.chars().count() <= MAX_ID_LEN;
        let id = valid_id.then_some(f.id.as_str());
        let topic = f.topic.as_deref();
        if let Some(expected) = &self.csrf {
            // Constant time, as for `X-RGN-CSRF`.
            let shown = f
                .csrf
                .as_deref()
                .is_some_and(|c| bool::from(c.as_bytes().ct_eq(expected.as_bytes())));
            if !shown {
                let e = Error::new(ErrorCode::PermissionDenied, "missing or invalid CSRF token")
                    .with_detail("reason", "csrf");
                return (error_frame(id, topic, &e, &self.trace_id()), true);
            }
            self.csrf = None;
        }
        let Some(id) = id else {
            let e = invalid("id", "id must have 1 to 64 characters");
            return (error_frame(None, topic, &e, &self.trace_id()), false);
        };
        let refused = |e: &Error, trace: &str| (error_frame(Some(id), topic, e, trace), false);
        match f.kind {
            WsClientFrameType::Unsubscribe => match self.topics.remove(id) {
                Some(task) => {
                    task.abort();
                    let reply = frame(Some(id), WsServerFrameType::Unsubscribed, None, None);
                    (reply, false)
                }
                None => refused(
                    &Error::new(ErrorCode::NotFound, "no stream with this id")
                        .with_detail("kind", "stream"),
                    &self.trace_id(),
                ),
            },
            WsClientFrameType::Subscribe => {
                self.topics.retain(|_, task| !task.is_finished());
                if self.topics.contains_key(id) {
                    return refused(&invalid("id", "id already in use"), &self.trace_id());
                }
                if self.topics.len() >= MAX_TOPICS {
                    let e = Error::new(
                        ErrorCode::ResourceExhausted,
                        "too many streams on this connection",
                    );
                    return refused(&e, &self.trace_id());
                }
                match self.watch(&f).await {
                    Ok((stream, trace)) => {
                        let topic = topic.unwrap_or_default().to_owned();
                        let reply =
                            frame(Some(id), WsServerFrameType::Subscribed, Some(&topic), None);
                        let task = forward(id.to_owned(), topic, stream, trace, out.clone());
                        self.topics.insert(id.to_owned(), task);
                        (reply, false)
                    }
                    Err(e) => refused(e.error(), e.trace_id()),
                }
            }
        }
    }

    /// Starts the watch a `subscribe` frame asks for, as the caller the handshake's
    /// credentials resolve to *now* (module docs, "Authorization").
    async fn watch(&self, f: &WsClientFrame) -> Result<(TaskStream<WatchItem>, String), ApiError> {
        let services = &self.state.services;
        let ctx = context_from_headers(&Method::GET, &self.headers, services.deps())?
            .with_peer(self.conn.clone());
        let principal = services
            .principal_resolver()
            .resolve(&ctx, self.conn.as_ref())
            .await
            .map_err(ApiError::on(&ctx))?;
        let ctx = ctx.with_principal(principal);
        let stream = async {
            gate::admit(&self.state, &ctx, rpc::WATCH).await?;
            let p = f.payload.clone().unwrap_or_default();
            let input = WatchInput {
                scope: topic_scope(f.topic.as_deref().unwrap_or_default())?,
                filter: p.filter.filter(|s| !s.is_empty()),
                full_document: p.full_document,
                before: p.full_document_before_change,
                resume: resume_token_in(p.resume_token.as_deref(), "resumeToken")?,
                resolved_interval: p
                    .resolved_interval_ms
                    .filter(|ms| *ms != 0)
                    .map(|ms| Duration::from_millis(u64::from(ms))),
                max_events: p
                    .max_events_per_poll
                    .filter(|n| *n != 0)
                    .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
            };
            let data = services
                .data()
                .ok_or_else(|| Error::new(ErrorCode::NotFound, "this node serves no data plane"))?;
            data.change_stream.watch(&ctx, input).await
        }
        .await
        .map_err(ApiError::on(&ctx))?;
        Ok((stream, ctx.trace_id_hex()))
    }
}

/// Forwards the items of one watch as frames until it ends, fails (the error frame is its
/// last) or the connection goes away.
fn forward(
    id: String,
    topic: String,
    mut stream: TaskStream<WatchItem>,
    trace_id: String,
    out: mpsc::Sender<String>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(item) = stream.next().await {
            let (text, last) = match item.and_then(|w| item_frame(&id, &topic, &w)) {
                Ok(text) => (text, false),
                Err(e) => (error_frame(Some(&id), Some(&topic), &e, &trace_id), true),
            };
            if out.send(text).await.is_err() || last {
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn fr_cdc_001_topics_name_a_collection_a_database_or_the_cluster() {
        assert_eq!(
            topic_scope("changes:shop.items").unwrap(),
            Scope::Collection("shop".into(), "items".into())
        );
        // Collection names may contain dots; database names cannot.
        assert_eq!(
            topic_scope("changes:shop.a.b").unwrap(),
            Scope::Collection("shop".into(), "a.b".into())
        );
        assert_eq!(
            topic_scope("changes:shop").unwrap(),
            Scope::Database("shop".into())
        );
        assert_eq!(topic_scope("changes:*").unwrap(), Scope::Cluster);
        for bad in ["", "changes:", "changes:shop.", "changes:.items", "logs"] {
            let e = topic_scope(bad).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad}");
        }
    }

    #[test]
    fn fr_cdc_001_error_frames_carry_the_rest_error_body() {
        let e = Error::new(ErrorCode::ResumeTokenExpired, "gone");
        let j: serde_json::Value =
            serde_json::from_str(&error_frame(Some("a"), Some("changes:*"), &e, "t")).unwrap();
        assert_eq!(j["id"], "a");
        assert_eq!(j["type"], "error");
        assert_eq!(j["payload"]["error"]["code"], 1032);
        assert_eq!(j["payload"]["error"]["traceId"], "t");
    }
}
