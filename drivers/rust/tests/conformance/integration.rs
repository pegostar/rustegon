// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Driver-specific tests against a real node (rust-driver.md §11).

use std::time::Duration;

use rustegon::{
    Client, Credential, Error, ErrorClass, Filter, ImportTarget, Settings, Sort,
    SubscriptionOptions, TlsSettings, TransactionOptions, Value, WatchOptions, doc,
    pb::{self, admin_service_client::AdminServiceClient},
};

use crate::fixture::{self, CLIENT_CERT_USER, Server};

fn tls_of(s: &Server) -> TlsSettings {
    TlsSettings {
        enabled: true,
        ca_file: Some(s.ca_file()),
        ..TlsSettings::default()
    }
}

fn admin_of(s: &Server, database: &str) -> Client {
    Client::new(
        Settings::builder()
            .endpoints([s.grpc.clone()])
            .tls(tls_of(s))
            .credential(Credential::scram("admin", s.admin_password.clone()))
            .default_database(database)
            .build()
            .unwrap(),
    )
    .unwrap()
}

async fn user(admin: &Client, req: pb::CreateUserRequest) {
    admin
        .admin(|ch, md| {
            let mut r = tonic::Request::new(req.clone());
            *r.metadata_mut() = md;
            async move { AdminServiceClient::new(ch).create_user(r).await }
        })
        .await
        .unwrap();
}

async fn drop_user(admin: &Client, name: &str) {
    let req = pb::DropUserRequest {
        name: name.to_owned(),
    };
    let _ = admin
        .admin(|ch, md| {
            let mut r = tonic::Request::new(req.clone());
            *r.metadata_mut() = md;
            async move { AdminServiceClient::new(ch).drop_user(r).await }
        })
        .await;
}

/// TC-DRV-RS-009 (ADR-034): a node with the default configuration serves plain text, and the
/// DEC-014 connection string without TLS options reaches it; a TLS client cannot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc_drv_rs_009_plain_text_default() {
    let dir = match fixture::find_binaries() {
        Ok(d) => d,
        Err(r) => return fixture::skip_or_fail(&r),
    };
    let s = Server::start(&dir, false).unwrap();
    let uri = format!("rustegon://admin:{}@{}/plain", s.admin_password, s.grpc);
    let c = Client::from_connection_string(&uri).unwrap();
    assert!(!c.settings().tls_enabled());
    c.create_database("plain")
        .if_not_exists(true)
        .await
        .unwrap();
    c.default_database()
        .create_collection("items")
        .await
        .unwrap();
    let coll = c.default_database().collection("items");
    coll.insert_one(doc! { "_id" => 1, "n" => "one" })
        .await
        .unwrap();
    let d = coll.find_by_id(1).await.unwrap().unwrap();
    assert_eq!(d.get("n"), Some(&Value::from("one")));
    c.close().await;
    let tls = Client::new(
        Settings::builder()
            .endpoints([s.grpc.clone()])
            .credential(Credential::scram("admin", s.admin_password.clone()))
            .tls(TlsSettings {
                enabled: true,
                ..TlsSettings::default()
            })
            .connect_timeout(Duration::from_secs(5))
            .operation_timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
    )
    .unwrap();
    assert!(
        tls.connect().await.is_err(),
        "a TLS client must not reach a plain-text node"
    );
}

/// TC-DRV-RS-007: TLS with the node's CA (the certificates of `rustegon init --tls`, node role as
/// URI SAN, ADR-035), wrong password, plain text refused, X.509 login.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc_drv_rs_007_tls_and_credentials() {
    let node = match fixture::shared_tls() {
        Ok(s) => s,
        Err(r) => return fixture::skip_or_fail(&r),
    };
    let s = &*node;
    let admin = admin_of(s, "x509db");
    admin.connect().await.unwrap();
    let info = admin.server_info().await.unwrap();
    assert_ne!(info.server_version, "");
    let bad = Client::new(
        Settings::builder()
            .endpoints([s.grpc.clone()])
            .tls(tls_of(s))
            .credential(Credential::scram("admin", "wrong-password-123"))
            .build()
            .unwrap(),
    )
    .unwrap();
    let e = bad.connect().await.unwrap_err();
    assert!(e.is(ErrorClass::Authentication), "{e}");
    let plain = Client::new(
        Settings::builder()
            .endpoints([s.grpc.clone()])
            .credential(Credential::scram("admin", s.admin_password.clone()))
            .operation_timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
    )
    .unwrap();
    assert!(
        plain.connect().await.is_err(),
        "plain text must not reach a TLS node"
    );
    // X.509: the client certificate issued by init maps to x509:CN=conf_x509.
    let name = format!("x509:CN={CLIENT_CERT_USER}");
    let _ = admin.drop_database("x509db").if_exists(true).await;
    admin.create_database("x509db").await.unwrap();
    admin
        .default_database()
        .create_collection("c")
        .await
        .unwrap();
    drop_user(&admin, &name).await;
    user(
        &admin,
        pb::CreateUserRequest {
            name: name.clone(),
            roles: vec![pb::RoleGrant {
                role: "read_write".into(),
                resource: "database:x509db".into(),
            }],
            ..Default::default()
        },
    )
    .await;
    let mut t = tls_of(s);
    t.certificate_file = Some(s.client_cert_file());
    t.key_file = Some(s.client_key_file());
    let x = Client::new(
        Settings::builder()
            .endpoints([s.grpc.clone()])
            .credential(Credential::x509())
            .tls(t)
            .default_database("x509db")
            .build()
            .unwrap(),
    )
    .unwrap();
    let coll = x.default_database().collection("c");
    coll.insert_one(doc! { "_id" => 1 }).await.unwrap();
    assert!(coll.find_by_id(1).await.unwrap().is_some());
    x.close().await;
    drop_user(&admin, &name).await;
    admin.drop_database("x509db").await.unwrap();
    // A closed client refuses operations without I/O.
    admin.close().await;
    assert!(matches!(
        admin.list_database_names().await,
        Err(Error::InvalidState(_))
    ));
}

/// TC-DRV-RS-026: one client shared by many concurrent tasks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc_drv_rs_026_concurrent_tasks() {
    let node = match fixture::shared_tls() {
        Ok(s) => s,
        Err(r) => return fixture::skip_or_fail(&r),
    };
    let s = &*node;
    let c = admin_of(s, "stress");
    let _ = c.drop_database("stress").if_exists(true).await;
    c.create_database("stress").await.unwrap();
    c.default_database().create_collection("c").await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..64i64 {
        let c = c.clone();
        tasks.push(tokio::spawn(async move {
            let coll = c.default_database().collection("c");
            coll.insert_one(doc! { "_id" => i, "v" => i * 2 }).await?;
            coll.find_by_id(i).await
        }));
    }
    for t in tasks {
        assert!(t.await.unwrap().unwrap().is_some());
    }
    let all = c
        .default_database()
        .collection("c")
        .find(Filter::empty())
        .to_list()
        .await
        .unwrap();
    assert_eq!(all.len(), 64);
    c.drop_database("stress").await.unwrap();
    c.close().await;
}

/// A fresh database `name` on the shared TLS node, as the admin.
async fn fresh_db(s: &Server, name: &str) -> Client {
    let c = admin_of(s, name);
    let _ = c.drop_database(name).if_exists(true).await;
    c.create_database(name).await.unwrap();
    c
}

/// TC-DRV-RS-031 (FR-BLK-002, PD-328): `import_documents` with `ImportTarget::Create` and a
/// small `batch_bytes`, so several batches go; ids are generated for documents without `_id`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc_drv_rs_031_import_create() {
    let node = match fixture::shared_tls() {
        Ok(s) => s,
        Err(r) => return fixture::skip_or_fail(&r),
    };
    let c = fresh_db(&node, "imp031").await;
    let coll = c.default_database().collection("items");
    let docs: Vec<_> = (0..250i64)
        .map(|i| {
            if i % 5 == 0 {
                doc! { "n" => i, "pad" => "x".repeat(40) }
            } else {
                doc! { "_id" => i, "n" => i, "pad" => "x".repeat(40) }
            }
        })
        .collect();
    let r = coll.import_documents(docs).batch_bytes(2048).await.unwrap();
    assert_eq!(r.documents, 250);
    assert!(r.bytes > 0);
    assert!(r.visible_at.wall_nanos > 0);
    let all = coll.find(Filter::empty()).to_list().await.unwrap();
    assert_eq!(all.len(), 250);
    let generated = all
        .iter()
        .filter(|d| matches!(d.get("_id"), Some(Value::ObjectId(_))))
        .count();
    assert_eq!(generated, 50, "ids generated for the documents without _id");
    c.drop_database("imp031").await.unwrap();
    c.close().await;
}

/// TC-DRV-RS-032 (FR-BLK-002, PD-328): `ImportTarget::ReplaceEmpty` keeps the unique index of
/// the empty target; a second import into the now non-empty collection fails with RGN-1031
/// `reason=not_empty` and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc_drv_rs_032_import_replace_empty() {
    let node = match fixture::shared_tls() {
        Ok(s) => s,
        Err(r) => return fixture::skip_or_fail(&r),
    };
    let c = fresh_db(&node, "imp032").await;
    let db = c.default_database();
    db.create_collection("c").await.unwrap();
    let coll = db.collection("c");
    coll.create_index("u_k", Sort::asc("k"))
        .unique(true)
        .await
        .unwrap();
    let docs: Vec<_> = (0..20i64).map(|i| doc! { "_id" => i, "k" => i }).collect();
    let r = coll
        .import_documents(docs)
        .target(ImportTarget::ReplaceEmpty)
        .await
        .unwrap();
    assert_eq!(r.documents, 20);
    assert_eq!(
        coll.find(Filter::empty()).to_list().await.unwrap().len(),
        20
    );
    let dup = coll
        .insert_one(doc! { "_id" => 100, "k" => 3 })
        .await
        .unwrap_err();
    assert_eq!(dup.code(), Some(1005), "the unique index survives: {dup:?}");
    let e = coll
        .import_documents(vec![doc! { "_id" => 200, "k" => 200 }])
        .target(ImportTarget::ReplaceEmpty)
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(1031), "{e:?}");
    assert_eq!(
        e.rustegon()
            .unwrap()
            .details
            .get("reason")
            .map(String::as_str),
        Some("not_empty")
    );
    assert_eq!(
        coll.find(Filter::empty()).to_list().await.unwrap().len(),
        20
    );
    assert!(coll.find_by_id(200).await.unwrap().is_none());
    c.drop_database("imp032").await.unwrap();
    c.close().await;
}

/// TC-DRV-RS-033 (FR-BLK-002, PD-328): a duplicate `_id` fails the import with RGN-1005 and
/// leaves nothing behind (the `Create` target stays absent).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc_drv_rs_033_import_duplicate_id_leaves_nothing() {
    let node = match fixture::shared_tls() {
        Ok(s) => s,
        Err(r) => return fixture::skip_or_fail(&r),
    };
    let c = fresh_db(&node, "imp033").await;
    let db = c.default_database();
    let docs = vec![
        doc! { "_id" => 1, "v" => "a" },
        doc! { "_id" => 2, "v" => "b" },
        doc! { "_id" => 1, "v" => "c" },
    ];
    let e = db
        .collection("dups")
        .import_documents(docs)
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(1005), "{e:?}");
    let names = db.list_collection_names().await.unwrap();
    assert!(!names.iter().any(|n| n == "dups"), "{names:?}");
    c.drop_database("imp033").await.unwrap();
    c.close().await;
}

/// TC-DRV-RS-034 (FR-BLK-002, PD-328): `batch_bytes` outside 1..=4 MiB is refused before any
/// I/O (the endpoint is unreachable, so only a client-side check can answer `Argument`).
#[tokio::test]
async fn tc_drv_rs_034_import_batch_bytes_validated() {
    let c = Client::new(
        Settings::builder()
            .endpoints(["127.0.0.1:1"])
            .default_database("d")
            .build()
            .unwrap(),
    )
    .unwrap();
    let coll = c.default_database().collection("c");
    for n in [0, 4_194_305] {
        let e = coll
            .import_documents(vec![doc! { "_id" => 1 }])
            .batch_bytes(n)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Argument(_)), "batch_bytes {n}: {e:?}");
    }
}

/// FR-CNT-001 / FR-REV-002 (PD-323): counters of one document (increment, read, delete, the
/// missing-document error), then revisions turned on by RGQL: replace, list, get by `_rev`,
/// the revision bin, revert.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fr_cnt_001_fr_rev_002_counters_and_revisions() {
    let node = match fixture::shared_tls() {
        Ok(s) => s,
        Err(r) => return fixture::skip_or_fail(&r),
    };
    let s = &*node;
    let c = admin_of(s, "rs_cr");
    let _ = c.drop_database("rs_cr").if_exists(true).await;
    c.create_database("rs_cr").await.unwrap();
    let db = c.default_database();
    db.create_collection("items").await.unwrap();
    let items = db.collection("items");
    items
        .insert_one(doc! { "_id" => 1i64, "n" => 0i64 })
        .await
        .unwrap();

    let counters = items.counters(1i64);
    counters.increment("views", 5).await.unwrap();
    counters.increment("views", -2).await.unwrap();
    let got = counters.get(["views", "nope"]).await.unwrap();
    assert_eq!(
        got.iter()
            .map(|c| (c.name.as_str(), c.value))
            .collect::<Vec<_>>(),
        [("views", Some(3)), ("nope", None)]
    );
    counters.delete("views").await.unwrap();
    assert_eq!(counters.get(Vec::<String>::new()).await.unwrap(), []);
    let e = items
        .counters(9i64)
        .increment("views", 1)
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(1030), "{e}");
    assert!(e.is(ErrorClass::Client), "{e}");

    let mut cur = db
        .query("ALTER COLLECTION items SET REVISIONS (ENABLED)", doc! {})
        .await
        .unwrap();
    cur.to_list().await.unwrap();
    let _ = cur.close().await;
    let v0 = items.find_by_id(1i64).await.unwrap().unwrap();
    let Some(Value::String(rev0)) = v0.get("_rev").cloned() else {
        panic!("no _rev in {v0:?}");
    };
    items
        .replace_one(Filter::id(1i64), doc! { "n" => 1i64 })
        .await
        .unwrap();
    let revs = items.list_revisions(1i64, None).await.unwrap();
    assert_eq!(revs.len(), 1);
    assert_eq!(revs[0].get("n"), Some(&Value::Int64(0)));
    let r = items.get_revision(1i64, &rev0).await.unwrap().unwrap();
    assert_eq!(r.get("n"), Some(&Value::Int64(0)));
    items.delete_one(Filter::id(1i64)).await.unwrap();
    assert_eq!(items.list_deleted_revisions().await.unwrap().len(), 1);
    let res = items.revert(1i64, &rev0).await.unwrap();
    assert!(res.inserted);
    assert_eq!(res.document.get("n"), Some(&Value::Int64(0)));
    c.drop_database("rs_cr").await.unwrap();
    c.close().await;
}

/// TC-DRV-RS-035 (FR-CDC-001, FR-CDC-005, PD-356): what the shared conformance cases do not
/// show — an event's database, commit timestamp and resume token, the stream's token following
/// it, `watch` refused on a transaction handle, the stored definition of a subscription and
/// the batch id kept by a redelivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc_drv_rs_035_change_stream_and_subscription_details() {
    let node = match fixture::shared_tls() {
        Ok(s) => s,
        Err(r) => return fixture::skip_or_fail(&r),
    };
    let c = fresh_db(&node, "cdc035").await;
    let db = c.default_database();
    db.create_collection("c").await.unwrap();
    let coll = db.collection("c");

    let mut stream = coll
        .watch(WatchOptions {
            resolved_interval: Some(Duration::from_millis(100)),
            ..WatchOptions::default()
        })
        .await
        .unwrap();
    assert!(stream.resume_token().is_empty(), "opened from now");
    coll.insert_one(doc! { "_id" => 1i64 }).await.unwrap();
    let e = stream.next().await.unwrap().unwrap();
    assert_eq!(
        (e.operation.as_str(), e.database.as_str()),
        ("insert", "cdc035")
    );
    assert_eq!(e.id, Value::Int64(1));
    assert!(e.commit_timestamp.wall_nanos > 0);
    assert!(e.resume_token.len() >= 14, "resume token format 1");
    assert_eq!(stream.resume_token(), e.resume_token);
    stream.close();

    let tx = c
        .begin_transaction(TransactionOptions::default())
        .await
        .unwrap();
    let in_txn = tx.collection("c").watch(WatchOptions::default()).await;
    assert!(matches!(in_txn, Err(Error::Argument(_))), "{in_txn:?}");
    tx.close().await.unwrap();

    let info = c
        .create_subscription(
            "cdc035_s",
            SubscriptionOptions {
                database: Some("cdc035".into()),
                collection: Some("c".into()),
                filter: Some("op = 'insert'".into()),
                full_document: true,
                ack_timeout: Some(Duration::from_secs(7)),
                batch_max: Some(10),
                start_after: Some(e.resume_token.clone()),
                ..SubscriptionOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(info.database.as_deref(), Some("cdc035"));
    assert_eq!(info.collection.as_deref(), Some("c"));
    assert_eq!(info.filter.as_deref(), Some("op = 'insert'"));
    assert!(info.full_document && !info.full_document_before_change && !info.concurrent);
    assert_eq!(
        (info.ack_timeout, info.batch_max),
        (Duration::from_secs(7), 10)
    );
    assert_eq!(info.frontiers.len(), 1);
    assert!(info.created_at_ms > 0);
    let listed = c.list_subscriptions().await.unwrap();
    assert!(listed.iter().any(|i| i.name == "cdc035_s"), "{listed:?}");

    coll.insert_one(doc! { "_id" => 2i64 }).await.unwrap();
    let mut w = c.consume("cdc035_s").await.unwrap();
    let first = w.next().await.unwrap().unwrap();
    assert_eq!(first.events.len(), 1, "started after the first insert");
    assert_eq!(first.events[0].id, Value::Int64(2));
    assert!(first.events[0].full_document.is_some());
    w.close().await;
    let mut w = c.consume("cdc035_s").await.unwrap();
    let again = w.next().await.unwrap().unwrap();
    assert_eq!(again.id, first.id, "a redelivery keeps the batch id");
    w.ack(&again).await.unwrap();
    w.close().await;
    assert!(w.next().await.is_err(), "closed");

    assert!(c.delete_subscription("cdc035_s").await.unwrap());
    c.drop_database("cdc035").await.unwrap();
    c.close().await;
}

/// TC-DRV-RS-039 (retry.yaml R9): an import that meets a dead address first reaches the live node
/// with its whole input. (On one node: the import is refused in cluster mode.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc_drv_rs_039_an_import_moves_on_with_its_whole_input() {
    let s = match fixture::shared_tls() {
        Ok(s) => s,
        Err(r) => return fixture::skip_or_fail(&r),
    };
    // Bound but not listening: refused, and nobody else can take the port.
    let dead = tokio::net::TcpSocket::new_v4().unwrap();
    dead.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let dead_address = dead.local_addr().unwrap().to_string();
    let admin = admin_of(&s, "moves_on");
    admin.create_database("moves_on").await.unwrap();
    // The import itself must meet the dead address, not the login before it: that takes a login
    // that went to the live node and an import that did not, one client in four.
    for n in 0..12 {
        let mut settings = admin.settings().clone();
        settings.endpoints = vec![dead_address.clone(), s.grpc.clone()];
        // Its call after the login would meet the dead address first and set it aside.
        settings.discover_topology = false;
        let c = Client::new(settings).unwrap();
        c.connect().await.unwrap();
        let docs = (0..50i64).map(|i| doc! { "_id" => i });
        let into = c.default_database().collection(&format!("c{n}"));
        assert_eq!(into.import_documents(docs).await.unwrap().documents, 50);
    }
    admin.drop_database("moves_on").await.unwrap();
}
