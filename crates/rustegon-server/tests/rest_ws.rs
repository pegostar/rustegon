// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Change streams over the WebSocket `/api/v1/ws` and data subscriptions over REST (M8a lane
//! CW; FR-CDC-001…005, protocol.md §4 and §4.1, PD-355), against a real plain-text REST
//! listener with an independent WebSocket client (tokio-tungstenite):
//! - TC-CDC-017: events with images and filter, resolved checkpoints, resumption after a
//!   token without redelivery, unsubscribe, refused frames;
//! - TC-API-011: the upgrade without credentials is refused; a cookie session must show its
//!   CSRF token in the first frame; every subscribe is authorized again (privileges, ended
//!   session);
//! - TC-CDC-018: subscriptions created, listed and deleted over REST, with the gRPC errors.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    // A real client over real sockets observes the server (ADR-029 covers the code under
    // test, not this observer).
    clippy::disallowed_methods,
    clippy::too_many_lines
)]

mod common;

use std::{net::SocketAddr, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
};
use common::{Binding, Harness, OTHER_PASSWORD, base_flags, bearer};
use futures_util::{SinkExt as _, StreamExt as _};
use rustegon_server::rest::{SESSION_COOKIE, csrf_token, router};
use serde_json::{Value as Json, json};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{self, Message, client::IntoClientRequest as _},
};
use tower::ServiceExt as _;

type Ws = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

struct Node {
    h: Harness,
    app: Router,
    addr: SocketAddr,
    /// `Bearer <admin session>`.
    admin: String,
}

async fn start() -> Node {
    let h = Harness::start(base_flags()).await;
    // The tests read their own writes back at once (the 3 s default lag is PD-335).
    h.engine.set_cdc_lag(Duration::ZERO);
    let app = router(&h.services, 64 << 20);
    let addr = h.rest_listener().await;
    let admin = bearer(&h.channel().await.admin_token().await);
    let node = Node {
        h,
        app,
        addr,
        admin,
    };
    let (status, _) = node
        .rest("POST", "/api/v1/databases", Some(json!({"name": "shop"})))
        .await;
    assert_eq!(status, 200);
    // Creates the collection the topics name.
    node.insert(0, "seed").await;
    node
}

impl Node {
    /// An in-process REST call as the admin: status and JSON body.
    async fn rest(&self, method: &str, path: &str, body: Option<Json>) -> (u16, Json) {
        self.rest_as(&self.admin, method, path, body).await
    }

    async fn rest_as(
        &self,
        authorization: &str,
        method: &str,
        path: &str,
        body: Option<Json>,
    ) -> (u16, Json) {
        let b = http::Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", authorization);
        let request = match body {
            Some(j) => b
                .header("content-type", "application/json")
                .body(Body::from(j.to_string()))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Json::Null))
    }

    async fn insert(&self, id: i64, status: &str) {
        let (code, body) = self
            .rest(
                "POST",
                "/api/v1/databases/shop/collections/items/documents",
                Some(json!({"documents": [{"_id": id, "status": status}]})),
            )
            .await;
        assert_eq!(code, 200, "{body}");
    }

    async fn connect(&self, headers: &[(&'static str, String)]) -> Result<Ws, tungstenite::Error> {
        let mut request = format!("ws://{}/api/v1/ws", self.addr)
            .into_client_request()
            .unwrap();
        for (name, value) in headers {
            request.headers_mut().insert(*name, value.parse().unwrap());
        }
        connect_async(request).await.map(|(ws, _)| ws)
    }

    async fn connect_admin(&self) -> Ws {
        self.connect(&[("authorization", self.admin.clone())])
            .await
            .unwrap()
    }
}

async fn send(ws: &mut Ws, frame: Json) {
    ws.send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
}

/// The next JSON frame; `None` when the server closed the connection.
async fn next(ws: &mut Ws) -> Option<Json> {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(20), ws.next())
            .await
            .expect("no frame in 20 s");
        match message {
            Some(Ok(Message::Text(text))) => return Some(serde_json::from_str(&text).unwrap()),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Close(_)) | Err(_)) | None => return None,
            Some(Ok(other)) => panic!("unexpected message {other:?}"),
        }
    }
}

/// Reads frames until one satisfies `wanted`; panics when the connection closes first.
async fn until(ws: &mut Ws, wanted: impl Fn(&Json) -> bool) -> Json {
    loop {
        let frame = next(ws).await.expect("connection closed");
        if wanted(&frame) {
            return frame;
        }
    }
}

fn is_event(id: &'static str) -> impl Fn(&Json) -> bool {
    move |f| f["id"] == id && f["type"] == "event" && f["payload"]["event"].is_object()
}

fn error_code(frame: &Json) -> u64 {
    assert_eq!(frame["type"], "error", "{frame}");
    frame["payload"]["error"]["code"].as_u64().unwrap()
}

#[tokio::test]
async fn tc_cdc_017_websocket_stream_delivers_events_checkpoints_and_resumes() {
    let node = start().await;
    let mut ws = node.connect_admin().await;
    send(
        &mut ws,
        json!({
            "id": "a", "type": "subscribe", "topic": "changes:shop.items",
            "payload": {
                "fullDocument": true,
                "filter": "fullDocument.status = 'paid'",
                "resolvedIntervalMs": 100
            }
        }),
    )
    .await;
    let subscribed = next(&mut ws).await.unwrap();
    assert_eq!(
        subscribed,
        json!({"id": "a", "type": "subscribed", "topic": "changes:shop.items"})
    );

    // The filter drops document 1; document 2 arrives with its image.
    node.insert(1, "open").await;
    node.insert(2, "paid").await;
    let frame = until(&mut ws, is_event("a")).await;
    assert_eq!(frame["topic"], "changes:shop.items");
    let event = &frame["payload"]["event"];
    assert_eq!(event["op"], "insert");
    assert_eq!(event["database"], "shop");
    assert_eq!(event["collection"], "items");
    assert_eq!(event["key"], 2);
    assert_eq!(event["reason"], "user");
    assert_eq!(event["fullDocument"]["status"], "paid");
    assert!(event.get("fullDocumentBeforeChange").is_none());
    assert!(
        event["commitTs"]["wallNs"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    let token = event["resumeToken"].as_str().unwrap().to_owned();

    // A checkpoint follows (FR-CDC-004), with its own resume token.
    let checkpoint = until(&mut ws, |f| f["payload"]["resolved"].is_object()).await;
    assert_eq!(checkpoint["type"], "event");
    assert!(checkpoint["payload"]["resolved"]["resumeToken"].is_string());
    assert!(checkpoint["payload"]["resolved"]["resolvedTs"]["wallNs"].is_string());

    // Refused frames leave the connection and the running stream alone.
    send(
        &mut ws,
        json!({"id": "a", "type": "subscribe", "topic": "changes:shop.items"}),
    )
    .await;
    let dup = until(&mut ws, |f| f["type"] == "error").await;
    assert_eq!(error_code(&dup), 1001);
    assert_eq!(dup["payload"]["error"]["details"]["field"], "id");
    send(
        &mut ws,
        json!({"id": "x", "type": "subscribe", "topic": "logs"}),
    )
    .await;
    let unknown = until(&mut ws, |f| f["type"] == "error").await;
    assert_eq!(error_code(&unknown), 1001);
    assert_eq!(unknown["payload"]["error"]["details"]["field"], "topic");
    send(
        &mut ws,
        json!({"id": "y", "type": "subscribe", "topic": "changes:nope.items"}),
    )
    .await;
    assert_eq!(
        error_code(&until(&mut ws, |f| f["type"] == "error").await),
        1030
    );
    send(
        &mut ws,
        json!({"id": "z", "type": "subscribe", "topic": "changes:shop.items",
               "payload": {"filter": "status ="}}),
    )
    .await;
    let code = error_code(&until(&mut ws, |f| f["type"] == "error").await);
    assert!((1010..=1012).contains(&code), "RGN-{code}");
    ws.send(Message::Text("not json".into())).await.unwrap();
    let malformed = until(&mut ws, |f| f["type"] == "error").await;
    assert_eq!(error_code(&malformed), 1001);
    assert!(malformed.get("id").is_none());

    // Unsubscribe: the stream stops; its id is free again.
    send(&mut ws, json!({"id": "a", "type": "unsubscribe"})).await;
    until(&mut ws, |f| f["type"] == "unsubscribed" && f["id"] == "a").await;
    send(&mut ws, json!({"id": "a", "type": "unsubscribe"})).await;
    assert_eq!(
        error_code(&until(&mut ws, |f| f["type"] == "error").await),
        1030
    );

    // Resume after document 2's token, on the same connection: 3 arrives, 2 never again.
    node.insert(3, "paid").await;
    send(
        &mut ws,
        json!({"id": "b", "type": "subscribe", "topic": "changes:shop.items",
               "payload": {"resumeToken": token, "resolvedIntervalMs": 100}}),
    )
    .await;
    until(&mut ws, |f| f["type"] == "subscribed" && f["id"] == "b").await;
    let resumed = until(&mut ws, is_event("b")).await;
    assert_eq!(resumed["payload"]["event"]["key"], 3);
    assert!(resumed["payload"]["event"].get("fullDocument").is_none());

    // A database topic and the cluster topic see the same change.
    send(
        &mut ws,
        json!({"id": "db", "type": "subscribe", "topic": "changes:shop"}),
    )
    .await;
    until(&mut ws, |f| f["type"] == "subscribed" && f["id"] == "db").await;
    send(
        &mut ws,
        json!({"id": "all", "type": "subscribe", "topic": "changes:*"}),
    )
    .await;
    until(&mut ws, |f| f["type"] == "subscribed" && f["id"] == "all").await;
    node.insert(4, "open").await;
    let (mut db, mut all) = (false, false);
    while !(db && all) {
        let f = until(&mut ws, |f| f["payload"]["event"]["key"] == 4).await;
        db |= f["id"] == "db";
        all |= f["id"] == "all";
    }

    // A token that is not one, and a binary frame (which ends the connection).
    send(
        &mut ws,
        json!({"id": "t", "type": "subscribe", "topic": "changes:shop.items",
               "payload": {"resumeToken": "!!"}}),
    )
    .await;
    let bad = until(&mut ws, |f| f["type"] == "error").await;
    assert_eq!(bad["payload"]["error"]["details"]["field"], "resumeToken");
    ws.send(Message::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    assert_eq!(
        error_code(&until(&mut ws, |f| f["type"] == "error").await),
        1001
    );
    while next(&mut ws).await.is_some() {}

    // Closed connections leave no watch task behind.
    let services = node.h.services.clone();
    let open = move || services.data().unwrap().change_stream.stats().open_streams;
    for _ in 0..100 {
        if open() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(open(), 0);
    node.h.stop().await;
}

#[tokio::test]
async fn tc_api_011_websocket_authentication_csrf_and_per_subscribe_authorization() {
    let node = start().await;
    let subscribe =
        |id: &str| json!({"id": id, "type": "subscribe", "topic": "changes:shop.items"});

    // No credentials: the upgrade itself is refused.
    match node.connect(&[]).await {
        Err(tungstenite::Error::Http(response)) => assert_eq!(response.status(), 401),
        other => panic!("anonymous upgrade: {other:?}"),
    }
    match node
        .connect(&[("authorization", "Bearer bm90LWEtc2Vzc2lvbg".into())])
        .await
    {
        Err(tungstenite::Error::Http(response)) => assert_eq!(response.status(), 401),
        other => panic!("unknown session: {other:?}"),
    }
    // Not an upgrade: a plain GET is RGN-1001.
    let (status, body) = node.rest("GET", "/api/v1/ws", None).await;
    assert_eq!((status, body["error"]["code"].as_u64()), (400, Some(1001)));

    // A cookie session must show its CSRF token in the first frame.
    let session = node.admin.strip_prefix("Bearer ").unwrap().to_owned();
    let cookie = ("cookie", format!("{SESSION_COOKIE}={session}"));
    for csrf in [None, Some(csrf_token("another-session"))] {
        let mut ws = node.connect(std::slice::from_ref(&cookie)).await.unwrap();
        let mut frame = subscribe("a");
        if let Some(c) = csrf {
            frame["csrf"] = json!(c);
        }
        send(&mut ws, frame).await;
        let refused = next(&mut ws).await.unwrap();
        assert_eq!(error_code(&refused), 4002);
        assert_eq!(refused["payload"]["error"]["details"]["reason"], "csrf");
        assert!(next(&mut ws).await.is_none(), "the connection must close");
    }
    let mut ws = node.connect(std::slice::from_ref(&cookie)).await.unwrap();
    let mut frame = subscribe("a");
    frame["csrf"] = json!(csrf_token(&session));
    send(&mut ws, frame).await;
    assert_eq!(next(&mut ws).await.unwrap()["type"], "subscribed");
    // Shown once: later frames need no token.
    send(&mut ws, subscribe("b")).await;
    until(&mut ws, |f| f["type"] == "subscribed" && f["id"] == "b").await;
    drop(ws);

    // A user without roles may connect, but no topic is its to watch; the connection stays.
    let (status, body) = node
        .rest(
            "POST",
            "/api/v1/users",
            Some(json!({"name": "nobody", "password": OTHER_PASSWORD})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let conn = node.h.channel().await;
    let nobody = conn
        .login("nobody", OTHER_PASSWORD, Binding::Plus)
        .await
        .unwrap()
        .session_token;
    let mut ws = node
        .connect(&[("authorization", bearer(&nobody))])
        .await
        .unwrap();
    for topic in ["changes:shop.items", "changes:shop", "changes:*"] {
        send(
            &mut ws,
            json!({"id": "a", "type": "subscribe", "topic": topic}),
        )
        .await;
        assert_eq!(error_code(&next(&mut ws).await.unwrap()), 4002, "{topic}");
    }
    // Granted the privilege on the collection, the user can watch it (and only it).
    let (status, body) = node
        .rest(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": "watcher", "privileges": [
                {"resource": "collection:shop.items", "actions": ["change_stream"]}
            ]})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = node
        .rest(
            "PATCH",
            "/api/v1/users/nobody",
            Some(json!({"roles": [{"role": "watcher", "resource": "cluster"}]})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    // The role change ended the user's sessions: the open connection starts no stream.
    send(&mut ws, subscribe("a")).await;
    assert_eq!(error_code(&next(&mut ws).await.unwrap()), 4005);
    let nobody = conn
        .login("nobody", OTHER_PASSWORD, Binding::Plus)
        .await
        .unwrap()
        .session_token;
    let mut ws = node
        .connect(&[("authorization", bearer(&nobody))])
        .await
        .unwrap();
    send(&mut ws, subscribe("a")).await;
    let granted = next(&mut ws).await.unwrap();
    assert_eq!(granted["type"], "subscribed", "{granted}");
    send(
        &mut ws,
        json!({"id": "b", "type": "subscribe", "topic": "changes:shop"}),
    )
    .await;
    assert_eq!(
        error_code(&until(&mut ws, |f| f["type"] == "error").await),
        4002
    );

    // After logout the open connection starts no new stream.
    let (status, _) = node
        .rest_as(
            &bearer(&nobody),
            "POST",
            "/api/v1/auth/logout",
            Some(json!({})),
        )
        .await;
    assert_eq!(status, 200);
    send(&mut ws, subscribe("c")).await;
    let code = error_code(&until(&mut ws, |f| f["type"] == "error").await);
    assert!(matches!(code, 4001 | 4005), "RGN-{code}");
    node.h.stop().await;
}

#[tokio::test]
async fn tc_cdc_018_rest_subscriptions_are_created_listed_and_deleted() {
    let node = start().await;
    node.insert(1, "open").await;
    let (status, body) = node
        .rest(
            "POST",
            "/api/v1/subscriptions",
            Some(json!({
                "name": "items_feed", "database": "shop", "collection": "items",
                "filter": "op = 'insert'", "mode": "concurrent", "partitions": 2,
                "fullDocument": true
            })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let sub = &body["subscription"];
    assert_eq!(sub["name"], "items_feed");
    assert_eq!(sub["database"], "shop");
    assert_eq!(sub["collection"], "items");
    assert_eq!(sub["filter"], "op = 'insert'");
    assert_eq!(sub["mode"], "concurrent");
    assert_eq!(sub["partitions"], 2);
    assert_eq!(sub["ackTimeoutMs"], 60_000);
    assert_eq!(sub["batchMax"], 4096);
    assert_eq!(sub["fullDocument"], true);
    assert_eq!(sub["frontiers"].as_array().unwrap().len(), 2);
    assert!(sub["frontiers"][0]["resumeToken"].is_string());
    assert!(sub["frontiers"][0]["timestamp"]["wallNs"].is_string());
    assert!(sub["createdAtUnixMs"].as_i64().unwrap() > 0);

    // A database-wide `single` subscription with defaults; the same name again is RGN-1031.
    let (status, body) = node
        .rest(
            "POST",
            "/api/v1/subscriptions",
            Some(json!({"name": "all_shop", "database": "shop"})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["subscription"]["mode"], "single");
    assert_eq!(body["subscription"]["partitions"], 1);
    assert!(body["subscription"].get("collection").is_none());
    let (status, body) = node
        .rest(
            "POST",
            "/api/v1/subscriptions",
            Some(json!({"name": "all_shop", "database": "shop"})),
        )
        .await;
    assert_eq!((status, body["error"]["code"].as_u64()), (409, Some(1031)));

    // Validation as on gRPC.
    for (request, code, field) in [
        (
            json!({"name": "x", "collection": "items"}),
            1001,
            "scope.database",
        ),
        (
            json!({"name": "x", "database": "shop", "startFrom": "!!"}),
            1001,
            "startFrom",
        ),
        (json!({"name": "x", "database": "nope"}), 1030, ""),
    ] {
        let (_, body) = node
            .rest("POST", "/api/v1/subscriptions", Some(request.clone()))
            .await;
        assert_eq!(body["error"]["code"], code, "{request}");
        if !field.is_empty() {
            assert_eq!(body["error"]["details"]["field"], field, "{request}");
        }
    }

    let (status, body) = node.rest("GET", "/api/v1/subscriptions", None).await;
    assert_eq!(status, 200);
    let names: Vec<&str> = body["subscriptions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["all_shop", "items_feed"]);

    let (status, body) = node
        .rest("DELETE", "/api/v1/subscriptions/items_feed", None)
        .await;
    assert_eq!((status, &body), (200, &json!({"deleted": true})));
    let (status, body) = node
        .rest("DELETE", "/api/v1/subscriptions/items_feed", None)
        .await;
    assert_eq!((status, body["error"]["code"].as_u64()), (404, Some(1030)));
    let (_, body) = node.rest("GET", "/api/v1/subscriptions", None).await;
    assert_eq!(body["subscriptions"].as_array().unwrap().len(), 1);
    node.h.stop().await;
}
