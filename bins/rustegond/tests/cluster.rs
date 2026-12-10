// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Process-level tests of cluster mode (M5 lane WR; replication.md §2 "Raft replica", "Peer
//! transport"; FR-REP-001, FR-CON-004, ADR-034, PD-301): three `rustegond` processes on
//! loopback with certificates of one generated CA form a Raft group; data written through the
//! leader is read through the next leader after the first one is killed, and the killed node
//! catches up when it comes back; plain text is refused; a request on a leader cut off from its
//! peers ends at its deadline with an unknown outcome instead of hanging. Every node serves
//! gRPC clients: a node without the lease forwards their calls to the leaseholder (TC-MM-007).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// The servers under test are separate OS processes on real time and real sockets: waiting for
// them cannot go through the sim-api.
#![allow(clippy::disallowed_methods)]

use std::{
    io::{BufRead as _, BufReader, Read as _},
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

use hyper_util::rt::TokioIo;
use rustegon_doc::{Document, Value, rdoc};
use rustegon_net::{
    CertAuthority, KeyAlgorithm, TlsContext, TlsMinVersion, TrustAnchors,
    rustls::pki_types::ServerName, tokio_rustls::TlsConnector,
};
use rustegon_proto::{
    status::error_detail_of,
    v1::{
        self as pb, AuthMechanism, AuthenticateRequest, CreateDatabaseRequest,
        auth_service_client::AuthServiceClient, authenticate_response::Step,
        change_stream_service_client::ChangeStreamServiceClient,
        document_service_client::DocumentServiceClient, query_service_client::QueryServiceClient,
        schema_service_client::SchemaServiceClient,
        transaction_service_client::TransactionServiceClient,
    },
};
use rustegon_security::authn::{
    scram::{ClientBinding, ScramClient},
    secret,
};
use rustegon_sim_api::{Connection, Network, OsRng, StdFileSystem, SystemClock, TokioNetwork};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tonic::{
    Request,
    codegen::tokio_stream::wrappers::ReceiverStream,
    metadata::MetadataValue,
    transport::{Channel, Endpoint},
};

/// Startup in a debug build includes PBKDF2 for the bootstrap admin.
const START_TIMEOUT: Duration = Duration::from_secs(120);
const STOP_TIMEOUT: Duration = Duration::from_secs(60);
/// Upper bound for elections, replication and catch-up.
const PATIENCE: Duration = Duration::from_secs(120);
/// A password that passes the policy (test-only, not a real secret).
const PASSWORD: &str = "q7Vz!m2Lp#9Rx4Tk";
const NODES: [u64; 3] = [1, 2, 3];

/// A three-node cluster's files: one CA, a certificate directory and a data directory per
/// node, the admin password file, and a fixed peer port per node.
struct Cluster {
    root: tempfile::TempDir,
    anchors: TrustAnchors,
    /// Node ids, `1..=n`; `peer_ports[id - 1]` is the peer port of node `id`.
    ids: Vec<u64>,
    peer_ports: Vec<u16>,
    /// `links[i][j]`: the port node `i + 1` dials to reach node `j + 1` (a cuttable proxy, see
    /// `chaos`); `None` dials the peer port directly.
    links: Option<Vec<Vec<u16>>>,
    password_file: PathBuf,
    extra: Vec<String>,
}

/// A port free right now (the node binds it a moment later; loopback makes a clash unlikely).
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

impl Cluster {
    fn new(extra: &[&str]) -> Self {
        Self::with_nodes(NODES.len(), extra)
    }

    /// A cluster of nodes `1..=n` (all in each other's peer list).
    fn with_nodes(n: usize, extra: &[&str]) -> Self {
        let ids: Vec<u64> = (1..=u64::try_from(n).unwrap()).collect();
        let root = tempfile::tempdir().unwrap();
        let clock = SystemClock::new();
        let (ca, ca_gen) = CertAuthority::generate(
            "rustegond cluster CA",
            KeyAlgorithm::EcdsaP256,
            &clock,
            &OsRng,
        )
        .unwrap();
        for &id in &ids {
            let certs = root.path().join(format!("n{id}")).join("certs");
            std::fs::create_dir_all(&certs).unwrap();
            std::fs::write(certs.join("ca.crt"), &ca_gen.cert_pem).unwrap();
            ca.issue_node(
                &format!("node{id}"),
                &["127.0.0.1".into(), "localhost".into()],
                &clock,
                &OsRng,
            )
            .unwrap()
            .write_files(
                &StdFileSystem,
                &certs.join("node.crt"),
                &certs.join("node.key"),
            )
            .unwrap();
        }
        let password_file = root.path().join("admin.pw");
        std::fs::write(&password_file, format!("{PASSWORD}\n")).unwrap();
        Self {
            anchors: TrustAnchors::from_pem(ca_gen.cert_pem.as_bytes(), "ca.crt").unwrap(),
            peer_ports: ids.iter().map(|_| free_port()).collect(),
            links: None,
            ids,
            password_file,
            extra: extra.iter().map(|s| (*s).to_owned()).collect(),
            root,
        }
    }

    fn dir(&self, id: u64) -> PathBuf {
        self.root.path().join(format!("n{id}"))
    }

    fn command(&self, id: u64, extra: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rustegond"));
        for (k, _) in std::env::vars_os() {
            let k = k.to_string_lossy().into_owned();
            if k.starts_with("RUSTEGON_") {
                cmd.env_remove(k);
            }
        }
        let index = |id: u64| usize::try_from(id - 1).unwrap();
        let peers: Vec<String> = self
            .ids
            .iter()
            .filter(|other| **other != id)
            .map(|&other| {
                let port = self
                    .links
                    .as_ref()
                    .map_or(self.peer_ports[index(other)], |l| {
                        l[index(id)][index(other)]
                    });
                format!("{other}=node{other}@127.0.0.1:{port}")
            })
            .collect();
        let port = self.peer_ports[usize::try_from(id - 1).unwrap()];
        let set = [
            format!("node.data_dir={}", self.dir(id).join("data").display()),
            format!(
                "security.certs_dir={}",
                self.dir(id).join("certs").display()
            ),
            "security.tls=true".into(),
            "log.stderr=false".into(),
            "listen.grpc=127.0.0.1:0".into(),
            "listen.http=127.0.0.1:0".into(),
            "auth.scram_iterations=100000".into(),
            "listen.shutdown_grace_secs=5".into(),
            // The harness retries logins until the first administrator exists; in release those
            // early refusals reached max_failures and locked `admin` for 900 s (security tests
            // cover the lockout).
            "lockout.enabled=false".into(),
            "cluster.enabled=true".into(),
            format!("cluster.node_id={id}"),
            format!("cluster.listen=127.0.0.1:{port}"),
            format!("cluster.peers={}", peers.join(",")),
        ];
        cmd.arg("--stop-on-stdin-eof")
            .arg("--admin-password-file")
            .arg(&self.password_file);
        for s in set.iter().chain(&self.extra) {
            cmd.arg("--set").arg(s);
        }
        cmd.args(extra);
        cmd
    }

    fn start(&self, id: u64) -> Daemon {
        Daemon::spawn(id, self.command(id, &[]))
    }

    fn client_config(&self) -> Arc<rustegon_net::rustls::ClientConfig> {
        let tls = TlsContext::new(Arc::new(SystemClock::new()), TlsMinVersion::Tls13);
        let mut config = tls.client_config(&self.anchors, None).unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(config)
    }

    async fn channel(&self, addr: SocketAddr) -> Channel {
        let config = self.client_config();
        Endpoint::from_static("http://localhost")
            .connect_with_connector(tower::service_fn(move |_| {
                let tls = TlsConnector::from(Arc::clone(&config));
                async move {
                    let conn: Box<dyn Connection> = TokioNetwork.connect(addr).await?;
                    let stream = tls
                        .connect(ServerName::try_from("localhost").unwrap(), conn)
                        .await?;
                    let io: Box<dyn Connection> = Box::new(stream);
                    Ok::<_, std::io::Error>(TokioIo::new(io))
                }
            }))
            .await
            .unwrap()
    }
}

/// A running `rustegond`.
struct Daemon {
    id: u64,
    child: Child,
    stdin: Option<ChildStdin>,
    grpc: SocketAddr,
    http: SocketAddr,
}

impl Daemon {
    fn spawn(id: u64, mut cmd: Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout_pipe = child.stdout.take().unwrap();
        let mut stderr_pipe = child.stderr.take().unwrap();
        let stderr = Arc::new(Mutex::new(String::new()));
        let (ready_tx, ready_rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout_pipe).lines() {
                let Ok(line) = line else { break };
                if let Some(rest) = line.strip_prefix("rustegond ready ") {
                    let _ = ready_tx.send(rest.to_owned());
                }
            }
        });
        let stderr_reader = {
            let stderr = Arc::clone(&stderr);
            std::thread::spawn(move || {
                let mut text = String::new();
                let _ = stderr_pipe.read_to_string(&mut text);
                stderr.lock().unwrap().push_str(&text);
            })
        };
        let Ok(ready) = ready_rx.recv_timeout(START_TIMEOUT) else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stderr_reader.join();
            panic!(
                "node {id} did not become ready; stderr:\n{}",
                stderr.lock().unwrap()
            );
        };
        let addr = |key: &str| -> SocketAddr {
            ready
                .split(' ')
                .find_map(|kv| kv.strip_prefix(key))
                .unwrap()
                .parse()
                .unwrap()
        };
        Self {
            id,
            child,
            stdin,
            grpc: addr("grpc="),
            http: addr("http="),
        }
    }

    /// Kills the process (a crash: no shutdown sequence).
    fn kill(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Closes stdin (graceful shutdown) and waits for the exit; `true` on exit code 0.
    fn stop(mut self) -> bool {
        drop(self.stdin.take());
        let deadline = Instant::now() + STOP_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.success();
            }
            assert!(Instant::now() < deadline, "node {} did not stop", self.id);
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// SCRAM-SHA-256 login; `None` when the node refuses it (a session is a write: the leaseholder
/// creates it, reached directly or through the node's forwarding; only once the first
/// administrator exists).
async fn try_login(channel: &Channel) -> Option<String> {
    login(channel).await.ok()
}

/// [`try_login`] with the reason of a refusal.
async fn login(channel: &Channel) -> Result<String, String> {
    let (client, _, first) = ScramClient::new(
        "admin",
        &secret(PASSWORD),
        ClientBinding::Unsupported,
        &OsRng,
    );
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    tx.send(AuthenticateRequest {
        mechanism: AuthMechanism::ScramSha256 as i32,
        payload: first.into_bytes(),
        client_info: None,
    })
    .await
    .map_err(|e| e.to_string())?;
    let mut stream = AuthServiceClient::new(channel.clone())
        .authenticate(ReceiverStream::new(rx))
        .await
        .map_err(|e| format!("authenticate: {e:?}"))?
        .into_inner();
    let step = stream
        .message()
        .await
        .map_err(|e| format!("first step: {e:?}"))?;
    let Some(Step::Challenge(server_first)) = step.and_then(|m| m.step) else {
        return Err("first step: no challenge".into());
    };
    let server_first = String::from_utf8(server_first).map_err(|e| e.to_string())?;
    let (fin, client_final) =
        tokio::task::spawn_blocking(move || client.server_first(&server_first))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("{e:?}"))?;
    tx.send(AuthenticateRequest {
        mechanism: 0,
        payload: client_final.into_bytes(),
        client_info: None,
    })
    .await
    .map_err(|e| e.to_string())?;
    let step = stream
        .message()
        .await
        .map_err(|e| format!("second step: {e:?}"))?;
    let Some(Step::Success(success)) = step.and_then(|m| m.step) else {
        return Err("second step: no success".into());
    };
    let server_final = std::str::from_utf8(&success.server_final).map_err(|e| e.to_string())?;
    fin.server_final(server_final)
        .map_err(|e| format!("{e:?}"))?;
    Ok(success.session_token)
}

fn authed<T>(message: T, token: &str) -> Request<T> {
    let mut r = Request::new(message);
    r.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Bearer {token}")).unwrap(),
    );
    r
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The leader `node` reports in `GET /cluster/members`, if any.
async fn reported_leader(cluster: &Cluster, node: &Daemon, token: &str) -> Option<u64> {
    let (status, body) = rest_json(
        cluster,
        node.http,
        token,
        "GET",
        "/api/v1/cluster/members",
        None,
    )
    .await;
    (status == 200).then(|| body["leaderId"].as_u64()).flatten()
}

/// Waits until one of `nodes` is the leaseholder: it names itself the leader and accepts a
/// login itself (any node accepts one once a leaseholder exists, by forwarding it). Returns
/// its index in `nodes`, a channel to it and a session token.
async fn leader(cluster: &Cluster, nodes: &[&Daemon]) -> (usize, Channel, String) {
    let start = Instant::now();
    let mut token = None;
    loop {
        for (i, node) in nodes.iter().enumerate() {
            let channel = cluster.channel(node.grpc).await;
            if token.is_none() {
                let login =
                    tokio::time::timeout(Duration::from_secs(10), try_login(&channel)).await;
                token = login.ok().flatten();
            }
            let Some(known) = &token else { continue };
            if reported_leader(cluster, node, known).await != Some(node.id) {
                continue;
            }
            // Served here, not forwarded: the leader holds the lease.
            let login = tokio::time::timeout(Duration::from_secs(10), try_login(&channel)).await;
            if let Ok(Some(own)) = login {
                return (i, channel, own);
            }
        }
        assert!(start.elapsed() < PATIENCE, "no leaseholder found");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn insert_request(id: i64, token: &str) -> Request<pb::InsertRequest> {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    authed(
        pb::InsertRequest {
            database: "shop".into(),
            collection: "items".into(),
            documents: vec![pb::Document {
                rdoc: rdoc::encode(&d).unwrap(),
            }],
            ..pb::InsertRequest::default()
        },
        token,
    )
}

async fn insert(channel: &Channel, token: &str, id: i64) {
    DocumentServiceClient::new(channel.clone())
        .insert(insert_request(id, token))
        .await
        .unwrap();
}

/// Whether document `id` of `shop.items` is visible through `channel` (a linearizable read).
async fn found(channel: &Channel, token: &str, id: i64) -> Result<bool, tonic::Status> {
    Ok(DocumentServiceClient::new(channel.clone())
        .get(authed(
            pb::GetRequest {
                database: "shop".into(),
                collection: "items".into(),
                id: Some(pb::Value {
                    rdoc_value: rdoc::encode_value(&Value::Int64(id)).unwrap(),
                }),
                consistency: Some(pb::ReadConsistency {
                    level: pb::ReadConsistencyLevel::Linearizable as i32,
                    max_staleness_ms: None,
                }),
                ..pb::GetRequest::default()
            },
            token,
        ))
        .await?
        .into_inner()
        .document
        .is_some())
}

/// `POST` of `{_id: id}` to `shop.items` over REST with the request timeout `timeout`
/// (`X-RGN-Timeout-Ms`); returns the status line and the whole response.
async fn rest_insert(
    cluster: &Cluster,
    addr: SocketAddr,
    token: &str,
    id: i64,
    timeout: Duration,
) -> (String, String) {
    let mut config = (*cluster.client_config()).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let conn: Box<dyn Connection> = TokioNetwork.connect(addr).await.unwrap();
    let mut stream = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), conn)
        .await
        .unwrap();
    let body = format!(r#"{{"documents":[{{"_id":{id}}}]}}"#);
    let request = format!(
        "POST /api/v1/databases/shop/collections/items/documents HTTP/1.1\r\nHost: localhost\r\n\
         Authorization: Bearer {token}\r\nX-RGN-Timeout-Ms: {}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        timeout.as_millis(),
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    // Flush: tokio-rustls may still buffer part of the request after `write_all` (PD-105).
    stream.flush().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text.lines().next().unwrap_or_default().to_owned();
    (status, text)
}

async fn create_shop(channel: &Channel, token: &str) {
    SchemaServiceClient::new(channel.clone())
        .create_database(authed(
            CreateDatabaseRequest {
                name: "shop".into(),
                ..CreateDatabaseRequest::default()
            },
            token,
        ))
        .await
        .unwrap();
}

/// FR-REP-001 / FR-CON-004: three nodes elect a leader that creates the first administrator;
/// a write acknowledged by the leader survives the leader's crash and is read through the new
/// leader; the crashed node, restarted, catches up with what was written while it was down.
#[test]
fn fr_rep_001_three_rustegond_nodes_fail_over_and_the_restarted_node_catches_up() {
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Option<Daemon>> = NODES.iter().map(|&id| Some(cluster.start(id))).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (first, channel, token) = leader(&cluster, &live).await;
        let first_id = live[first].id;
        create_shop(&channel, &token).await;
        insert(&channel, &token, 1).await;
        drop(live);

        // Crash the leader: the other two elect a new one, which has the acknowledged write.
        let index = usize::try_from(first_id - 1).unwrap();
        nodes[index].take().unwrap().kill();
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (second, channel, token) = leader(&cluster, &live).await;
        let second_grpc = live[second].grpc;
        assert!(
            found(&channel, &token, 1).await.unwrap(),
            "acknowledged write lost"
        );
        insert(&channel, &token, 2).await;
        drop(live);

        // The old leader comes back and the second leader dies: a quorum now needs the
        // restarted node, so the next acknowledged write proves it caught up.
        nodes[index] = Some(cluster.start(first_id));
        let second = nodes
            .iter()
            .flatten()
            .find(|n| n.grpc == second_grpc)
            .map(|n| usize::try_from(n.id - 1).unwrap())
            .unwrap();
        nodes[second].take().unwrap().kill();
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (third, channel, token) = leader(&cluster, &live).await;
        assert!(found(&channel, &token, 1).await.unwrap());
        assert!(found(&channel, &token, 2).await.unwrap());
        insert(&channel, &token, 3).await;
        // The other node holds no lease: it forwards reads and writes to the leaseholder
        // (TC-MM-007), so it serves them as well.
        let other = cluster.channel(live[1 - third].grpc).await;
        assert!(found(&other, &token, 3).await.unwrap());
        insert(&other, &token, 4).await;
        assert!(found(&channel, &token, 4).await.unwrap());
    });
    for node in nodes.into_iter().flatten() {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// `shop.items` document `id` written and read back with `linearizable` consistency through
/// `channel`, once outside and once inside an explicit transaction (ids `id` and `id + 1`), with
/// a session opened through the same channel. Every call must succeed: no `RGN-3001` reaches
/// the client of a gateway without the lease (TC-MM-007).
async fn write_and_read_through(channel: &Channel, id: i64) {
    let token = login(channel)
        .await
        .unwrap_or_else(|e| panic!("login through the gateway: {e}"));
    insert(channel, &token, id).await;
    assert!(
        found(channel, &token, id).await.unwrap(),
        "write {id} not read back"
    );

    let mut txns = TransactionServiceClient::new(channel.clone());
    let txn = txns
        .begin(authed(
            pb::BeginRequest {
                consistency: Some(pb::ReadConsistency {
                    level: pb::ReadConsistencyLevel::Linearizable as i32,
                    max_staleness_ms: None,
                }),
                ..pb::BeginRequest::default()
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner()
        .txn_id;
    let mut request = insert_request(id + 1, &token);
    request.get_mut().txn_id = Some(txn.clone());
    DocumentServiceClient::new(channel.clone())
        .insert(request)
        .await
        .unwrap();
    let inside = DocumentServiceClient::new(channel.clone())
        .get(authed(
            pb::GetRequest {
                database: "shop".into(),
                collection: "items".into(),
                id: Some(pb::Value {
                    rdoc_value: rdoc::encode_value(&Value::Int64(id + 1)).unwrap(),
                }),
                txn_id: Some(txn.clone()),
                ..pb::GetRequest::default()
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(inside.document.is_some(), "the transaction's own write");
    txns.commit(authed(pb::CommitRequest { txn_id: txn }, &token))
        .await
        .unwrap();
    assert!(found(channel, &token, id + 1).await.unwrap());
}

/// Waits until every node of `nodes` names `holder` as the leader: their forwarding then goes
/// there.
async fn leader_known(cluster: &Cluster, nodes: &[&Daemon], token: &str, holder: u64) {
    let start = Instant::now();
    for node in nodes {
        while reported_leader(cluster, node, token).await != Some(holder) {
            assert!(
                start.elapsed() < PATIENCE,
                "node {} does not know leader {holder}",
                node.id
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Whether `status` is an error a client may retry (the request either did nothing, or its
/// outcome is unknown and a retry with the same request id is safe), never a wrong answer.
fn retryable(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::DeadlineExceeded
        || error_detail_of(status).is_some_and(|d| d.retryable)
}

/// TC-MM-007 (AC-MM-002, FR-MM-001; PD-445, PD-480): on three nodes, for every ordered pair
/// (gateway, leaseholder) with gateway ≠ leaseholder, a client connected only to the gateway
/// logs in, writes a document and reads it back linearizably, inside and outside an explicit
/// transaction; every call succeeds. The lease is moved between rounds (the leaseholder is
/// stopped and restarted: rustegond has no lease transfer API yet) until each node held it.
/// Then the leaseholder is killed: through a surviving gateway every call either succeeds once
/// a new leaseholder serves, or fails with a retryable error, and no acknowledged write is ever
/// missing from a successful linearizable read.
#[test]
#[allow(clippy::too_many_lines)] // One scenario across lease moves and a crash.
fn tc_mm_007_every_node_serves_through_the_leaseholder() {
    /// Rounds of lease moves before giving up: each move lands on one of the two other nodes
    /// at random, so covering all three holders takes 3 to 4 rounds on average.
    const MAX_ROUNDS: usize = 16;
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Option<Daemon>> = NODES.iter().map(|&id| Some(cluster.start(id))).collect();
    let index = |id: u64| usize::try_from(id - 1).unwrap();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        drop(live);
        let mut pairs = std::collections::BTreeSet::new();
        let mut next = 1000;
        let mut rounds = 0;
        let holder = loop {
            rounds += 1;
            assert!(rounds <= MAX_ROUNDS, "pairs covered: {pairs:?}");
            let live: Vec<&Daemon> = nodes.iter().flatten().collect();
            let (at, _, token) = leader(&cluster, &live).await;
            let holder = live[at].id;
            leader_known(&cluster, &live, &token, holder).await;
            for gateway in live.iter().filter(|n| n.id != holder) {
                let channel = cluster.channel(gateway.grpc).await;
                write_and_read_through(&channel, next).await;
                next += 2;
                pairs.insert((gateway.id, holder));
            }
            if pairs.len() == NODES.len() * (NODES.len() - 1) {
                break holder;
            }
            // A transaction begun through a gateway lives on the holder (PD-481).
            let gateway = cluster
                .channel(live.iter().find(|n| n.id != holder).unwrap().grpc)
                .await;
            let txn = TransactionServiceClient::new(gateway.clone())
                .begin(authed(pb::BeginRequest::default(), &token))
                .await
                .unwrap()
                .into_inner()
                .txn_id;
            drop(live);
            // Move the lease: the holder stops, the two others elect, the holder comes back.
            assert!(nodes[index(holder)].take().unwrap().stop());
            let live: Vec<&Daemon> = nodes.iter().flatten().collect();
            leader(&cluster, &live).await;
            drop(live);
            nodes[index(holder)] = Some(cluster.start(holder));
            // Its next statement cannot be served under the new lease: a retryable error
            // (RGN-2002 coordinator_lost once the gateway routes to the new holder).
            let mut request = insert_request(next, &token);
            request.get_mut().txn_id = Some(txn);
            next += 2;
            let err = DocumentServiceClient::new(gateway)
                .insert(request)
                .await
                .expect_err("a transaction of the old lease");
            assert!(retryable(&err), "{err:?}");
        };
        eprintln!("TC-MM-007: all six pairs covered in {rounds} rounds");

        // The leaseholder dies. Channels to the survivors were opened before.
        let mut gateways = Vec::new();
        for node in nodes.iter().flatten().filter(|n| n.id != holder) {
            gateways.push(cluster.channel(node.grpc).await);
        }
        let (_, _, token) = {
            let live: Vec<&Daemon> = nodes.iter().flatten().collect();
            leader(&cluster, &live).await
        };
        let mut acked = next - 1;
        let killed = Instant::now();
        nodes[index(holder)].take().unwrap().kill();
        let (mut wrote, mut read) = (false, false);
        while !(wrote && read) {
            assert!(
                killed.elapsed() < PATIENCE,
                "no leaseholder after the crash"
            );
            for gateway in &gateways {
                let attempt = DocumentServiceClient::new(gateway.clone())
                    .insert(insert_request(next, &token))
                    .await;
                match attempt {
                    Ok(_) => {
                        wrote = true;
                        acked = next;
                    }
                    Err(e) => assert!(retryable(&e), "insert {next}: {e:?}"),
                }
                // An insert with an unknown outcome may still commit: never reuse its id.
                next += 1;
                match found(gateway, &token, acked).await {
                    Ok(visible) => {
                        assert!(
                            visible,
                            "acknowledged write {acked} missing: a wrong answer"
                        );
                        read = true;
                    }
                    Err(e) => assert!(retryable(&e), "read {acked}: {e:?}"),
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        eprintln!(
            "TC-MM-007: served again {:?} after the crash",
            killed.elapsed()
        );
    });
    for node in nodes.into_iter().flatten() {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// `GET /cluster/ranges` on `node`: the leaseholder it names for range 1 and its lease
/// sequence.
async fn range_lease(cluster: &Cluster, node: &Daemon, token: &str) -> (Option<u64>, u64) {
    let (status, body) = rest_json(
        cluster,
        node.http,
        token,
        "GET",
        "/api/v1/cluster/ranges",
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let range = &body["ranges"][0];
    assert_eq!(range["rangeId"], 1, "{body}");
    (
        range["leaseholderId"].as_u64(),
        range["leaseSequence"].as_u64().unwrap_or(0),
    )
}

/// TC-MM-008 (FR-MM-002, PD-521, PD-523), the lease transfer API on three `rustegond`
/// processes: every node lists the range with the same leaseholder; a transfer asked on a node
/// that does not hold the lease is refused with RGN-3001 naming the holder, one to a node that
/// is not a voter with RGN-1001; asked on the holder it moves the lease (sequence + 1) and the
/// leadership to the target, which every node then names. The gRPC forwarding follows the
/// lease (PD-522): a client of the *old* holder writes and reads linearizably through it. The
/// lease is moved once to each other node. Lease balancing runs meanwhile and never moves the
/// single range (a node holding one lease more than the others is balanced).
#[test]
#[allow(clippy::too_many_lines)] // One scenario across successive moves.
fn tc_mm_008_lease_transfer_api_moves_the_lease_and_forwarding_follows_it() {
    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (at, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        let mut holder = live[at].id;
        let (_, mut sequence) = range_lease(&cluster, live[at], &token).await;
        let mut next = 5000;
        for _ in 0..2 {
            // Every node names the holder (the lease is replicated state).
            let start = Instant::now();
            for node in &nodes {
                while range_lease(&cluster, node, &token).await.0 != Some(holder) {
                    assert!(start.elapsed() < PATIENCE, "node {} disagrees", node.id);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            let old = nodes.iter().find(|n| n.id == holder).unwrap();
            let target = NODES
                .iter()
                .copied()
                .find(|id| *id != holder && *id != (holder % 3) + 1)
                .unwrap();
            let bystander = nodes
                .iter()
                .find(|n| n.id != holder && n.id != target)
                .unwrap();
            let body = format!(r#"{{"targetNodeId":{target}}}"#);
            let path = "/api/v1/cluster/ranges/1/lease";

            let (status, refused) =
                rest_json(&cluster, bystander.http, &token, "POST", path, Some(&body)).await;
            assert_eq!(refused["error"]["code"], 3001, "{status} {refused}");
            assert_eq!(
                refused["error"]["details"]["leader"],
                holder.to_string(),
                "{refused}"
            );
            let (status, refused) = rest_json(
                &cluster,
                old.http,
                &token,
                "POST",
                path,
                Some(r#"{"targetNodeId":9}"#),
            )
            .await;
            assert_eq!(refused["error"]["code"], 1001, "{status} {refused}");

            // The target may still be catching up right after a move: retryable, call again.
            let start = Instant::now();
            let moved = loop {
                let (status, answer) =
                    rest_json(&cluster, old.http, &token, "POST", path, Some(&body)).await;
                if status == 200 {
                    break answer;
                }
                assert_eq!(answer["error"]["code"], 3002, "{status} {answer}");
                assert!(
                    start.elapsed() < PATIENCE,
                    "the transfer never started: {answer}"
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
            };
            assert_eq!(moved["leaseholderId"], target, "{moved}");
            assert_eq!(moved["localServes"], false, "{moved}");
            let (named, seq) = range_lease(&cluster, old, &token).await;
            assert_eq!(named, Some(target));
            assert!(seq > sequence, "{seq} after {sequence}");
            sequence = seq;
            holder = target;

            // Through the old holder, now a gateway: forwarded to the new one.
            let gateway = cluster.channel(old.grpc).await;
            write_and_read_through(&gateway, next).await;
            next += 2;
        }
        // Balancing never moved the single lease meanwhile.
        for node in &nodes {
            assert_eq!(
                range_lease(&cluster, node, &token).await,
                (Some(holder), sequence)
            );
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// FR-REP-004 / AC-REP-004 (PD-363, DEC-034): under a steady write and read load the
/// leaseholder is killed; the time from the kill until a write, and a linearizable read of the
/// last acknowledged write, succeed again on a surviving node is measured. With the default
/// timings the analytical worst case is 3.6 s plus a commit (replication.md §4 "Failover
/// time"); the assertion allows the 4.5 s target plus 1.5 s for a loaded host (several test
/// processes, debug build), which still fails well before the 10 s bound and on a return to
/// the former 9 s lease whenever more than 6 s of it were left. A single sample, not the p99 of
/// AC-REP-004's benchmark (BM-FAIL-01).
#[test]
fn fr_rep_004_failover_under_load_is_within_the_target() {
    const LIMIT: Duration = Duration::from_secs(6);
    // Bounds one attempt on a node that accepted a proposal it can no longer commit.
    const ATTEMPT: Duration = Duration::from_secs(1);
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Option<Daemon>> = NODES.iter().map(|&id| Some(cluster.start(id))).collect();
    let (write, read) = runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (first, channel, token) = leader(&cluster, &live).await;
        let leader_id = live[first].id;
        create_shop(&channel, &token).await;
        // Channels opened before the crash: the client only retries, as a driver would, and
        // never dials the dead node (a refused loopback dial takes seconds on Windows).
        let mut survivors = Vec::new();
        for node in live.iter().filter(|n| n.id != leader_id) {
            survivors.push(cluster.channel(node.grpc).await);
        }
        drop(live);
        let mut acked = 0;
        let load_until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < load_until {
            insert(&channel, &token, acked + 1).await;
            acked += 1;
            assert!(found(&channel, &token, acked).await.unwrap());
        }
        let killed = Instant::now();
        nodes[usize::try_from(leader_id - 1).unwrap()]
            .take()
            .unwrap()
            .kill();
        let (mut write, mut read) = (None, None);
        let mut next = acked + 1;
        while write.is_none() || read.is_none() {
            assert!(
                killed.elapsed() < PATIENCE,
                "no leaseholder after the crash"
            );
            for survivor in &survivors {
                if write.is_none() {
                    let mut client = DocumentServiceClient::new(survivor.clone());
                    let insert = client.insert(insert_request(next, &token));
                    if let Ok(Ok(_)) = tokio::time::timeout(ATTEMPT, insert).await {
                        write = Some(killed.elapsed());
                        acked = next;
                    }
                    // A timed-out insert may still commit: never reuse its id.
                    next += 1;
                }
                if read.is_none()
                    && let Ok(Ok(visible)) =
                        tokio::time::timeout(ATTEMPT, found(survivor, &token, acked)).await
                {
                    assert!(
                        visible,
                        "acknowledged write {acked} missed by a linearizable read"
                    );
                    read = Some(killed.elapsed());
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        (write.unwrap(), read.unwrap())
    });
    eprintln!(
        "FR-REP-004 failover: first write after {write:?}, first linearizable read after {read:?}"
    );
    assert!(write <= LIMIT, "first write {write:?} after the crash");
    assert!(
        read <= LIMIT,
        "first linearizable read {read:?} after the crash"
    );
    for node in nodes.into_iter().flatten() {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// FR-REP-004 under epoch leases (ADR-045, DEC-038): three `rustegond`, the store split at
/// `shop.items` id 100 so range 2 runs an epoch lease (range 1, holding the liveness records,
/// keeps its expiration lease). Range 1's lease is moved to node 1, range 2's to node 2 (one
/// each: lease balancing would undo two on one node, so the worst case of ADR-045's budget,
/// range 1 failing over too, is not reproduced here). Under a write and read load on range 2
/// through node 3, node 2 is killed: the survivors increment its epoch once its record expired
/// (≤ 3 s + the clock margin) and take range 2 over. The time until a write to range 2 and a
/// linearizable read of the last acknowledged one succeed on a survivor is measured.
/// Analytical bound 3.7 s + two commits;
/// the assertion allows the 4.5 s target plus 1.5 s for a loaded host, as
/// `fr_rep_004_failover_under_load_is_within_the_target` does, and fails well before the
/// ~10 s that the former 9 s liveness expiry would give.
#[test]
#[allow(clippy::too_many_lines)] // One scenario across a failover: splitting it hides the sequence.
fn fr_rep_004_epoch_lease_failover_is_within_the_target() {
    const LIMIT: Duration = Duration::from_secs(6);
    const ATTEMPT: Duration = Duration::from_secs(1);
    const VICTIM: u64 = 2;
    let cluster = Cluster::new(&["range.auto_split=false", "range.auto_merge=false"]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    let (write, read) = runtime().block_on(async {
        let token = {
            let live: Vec<&Daemon> = nodes.iter().collect();
            let (_, channel, token) = leader(&cluster, &live).await;
            create_shop(&channel, &token).await;
            execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
            execute_retrying(
                &channel,
                &token,
                "ALTER COLLECTION shop.items SPLIT AT (100)",
            )
            .await;
            ranges_everywhere(&cluster, &live, &token, 2).await;
            token
        };
        let mut acked = 0;
        move_lease(&cluster, &nodes, &token, 1, 1).await;
        move_lease(&cluster, &nodes, &token, 2, VICTIM).await;
        let mut survivors = Vec::new();
        for node in nodes.iter().filter(|n| n.id != VICTIM) {
            survivors.push(cluster.channel(node.grpc).await);
        }
        let gateway = survivors[1].clone();
        let mut next = 100;
        // Still where they were put (a balanced layout: nothing moves them).
        assert_eq!(
            leaseholders(&cluster, &nodes[0], &token).await,
            [Some(1), Some(VICTIM)]
        );
        // `shop.items` is hash-sharded: only the `_id`s whose key lies past the split point
        // are range 2's.
        let split = range_2_start(&cluster, &nodes[0], &token).await;
        let in_range_2 = |id: i64| doc_key_of(&split, id) >= split;
        let next_in_range_2 =
            |from: i64| (from..from + 1_000_000).find(|id| in_range_2(*id)).unwrap();
        next = next_in_range_2(next);
        let load_until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < load_until {
            assert!(insert_acknowledged(&gateway, &token, next).await);
            acked = next;
            next = next_in_range_2(next + 1);
            assert!(found(&gateway, &token, acked).await.unwrap());
        }
        let (_, epoch) = await_liveness(&cluster, &nodes[0], &token, VICTIM, "live", |s, _| {
            s == "live"
        })
        .await;
        // Range 2 under an epoch lease right now (a transfer gives a v1 lease until the holder
        // converts it, and a loaded holder falls back to v1 for a while, ADR-045 points 5, 7).
        epoch_lease_now(&cluster, &nodes[1], &token).await;
        let victim = nodes.iter().position(|n| n.id == VICTIM).unwrap();
        let killed = Instant::now();
        nodes.remove(victim).kill();
        let (mut write, mut read) = (None, None);
        while write.is_none() || read.is_none() {
            assert!(
                killed.elapsed() < PATIENCE,
                "no leaseholder after the crash"
            );
            for survivor in &survivors {
                if write.is_none() {
                    let mut client = DocumentServiceClient::new(survivor.clone());
                    let insert = client.insert(insert_request(next, &token));
                    if let Ok(Ok(_)) = tokio::time::timeout(ATTEMPT, insert).await {
                        write = Some(killed.elapsed());
                        acked = next;
                    }
                    // A timed-out insert may still commit: never reuse its id.
                    next = next_in_range_2(next + 1);
                }
                if read.is_none()
                    && let Ok(Ok(visible)) =
                        tokio::time::timeout(ATTEMPT, found(survivor, &token, acked)).await
                {
                    assert!(
                        visible,
                        "acknowledged write {acked} missed by a linearizable read"
                    );
                    read = Some(killed.elapsed());
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The take-over went through the epoch increment (ADR-045 point 4), not a v1 expiry.
        await_liveness(
            &cluster,
            &nodes[0],
            &token,
            VICTIM,
            "incremented",
            |_, e| e > epoch,
        )
        .await;
        (write.unwrap(), read.unwrap())
    });
    eprintln!(
        "FR-REP-004 epoch-lease failover: first write after {write:?}, first linearizable read after {read:?}"
    );
    assert!(write <= LIMIT, "first write {write:?} after the crash");
    assert!(
        read <= LIMIT,
        "first linearizable read {read:?} after the crash"
    );
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// ADR-045 point 7, PD-632 under load (DEC-038): the holder of range 1's expiration lease
/// (node 1) is killed while live node 2 holds range 2's epoch lease and a client writes to range
/// 2 through node 3. Range 1 fails over in up to ~3.6 s, longer than node 2's 3 s liveness
/// expiry, so node 2's heartbeats fail meanwhile: it must fall back to an expiration lease
/// through range 2's own log and keep serving, and nobody may increment its epoch. Asserted:
/// node 2 keeps its epoch, and the longest gap between two acknowledged writes to range 2 stays
/// within FR-REP-004's 4.5 s plus 1.5 s for a loaded host (the gap is printed: 2.4–2.7 s
/// measured, a pause whose cause is not isolated yet, PD-683).
#[test]
fn fr_rep_004_range_1_failover_keeps_a_live_nodes_epoch_lease_serving() {
    const LIMIT: Duration = Duration::from_secs(6);
    const ATTEMPT: Duration = Duration::from_secs(1);
    const WATCH: Duration = Duration::from_secs(8);
    let cluster = Cluster::new(&["range.auto_split=false", "range.auto_merge=false"]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    let gap = runtime().block_on(async {
        let token = {
            let live: Vec<&Daemon> = nodes.iter().collect();
            let (_, channel, token) = leader(&cluster, &live).await;
            create_shop(&channel, &token).await;
            execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
            execute_retrying(
                &channel,
                &token,
                "ALTER COLLECTION shop.items SPLIT AT (100)",
            )
            .await;
            ranges_everywhere(&cluster, &live, &token, 2).await;
            token
        };
        move_lease(&cluster, &nodes, &token, 1, 1).await;
        move_lease(&cluster, &nodes, &token, 2, 2).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let split = range_2_start(&cluster, &nodes[1], &token).await;
        let in_range_2 = |id: i64| doc_key_of(&split, id) >= split;
        let next_in_range_2 =
            |from: i64| (from..from + 1_000_000).find(|id| in_range_2(*id)).unwrap();
        let gateway = cluster.channel(nodes[2].grpc).await;
        let mut next = next_in_range_2(100);
        for _ in 0..10 {
            assert!(insert_acknowledged(&gateway, &token, next).await);
            next = next_in_range_2(next + 1);
        }
        assert_eq!(
            leaseholders(&cluster, &nodes[1], &token).await,
            [Some(1), Some(2)]
        );
        let (_, epoch) =
            await_liveness(&cluster, &nodes[1], &token, 2, "live", |s, _| s == "live").await;
        let killed = Instant::now();
        nodes.remove(0).kill();
        let mut last = killed;
        let mut gap = Duration::ZERO;
        while killed.elapsed() < WATCH {
            let mut client = DocumentServiceClient::new(gateway.clone());
            let insert = client.insert(insert_request(next, &token));
            if let Ok(Ok(_)) = tokio::time::timeout(ATTEMPT, insert).await {
                gap = gap.max(last.elapsed());
                last = Instant::now();
            }
            // A timed-out insert may still commit: never reuse its id.
            next = next_in_range_2(next + 1);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        gap = gap.max(last.elapsed());
        // Node 2 kept heartbeating through range 1's failover: never incremented.
        let (_, after) =
            await_liveness(&cluster, &nodes[0], &token, 2, "live", |s, _| s == "live").await;
        assert_eq!(
            after, epoch,
            "node 2 lost its epoch during range 1's failover"
        );
        gap
    });
    eprintln!("PD-632: longest gap between range 2 writes across range 1's failover: {gap:?}");
    assert!(gap <= LIMIT, "range 2 paused {gap:?}");
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// Waits until range 2 runs under an epoch lease, as `node` applied it (`leaseEpoch`).
async fn epoch_lease_now(cluster: &Cluster, node: &Daemon, token: &str) {
    let start = Instant::now();
    loop {
        let (_, ranges) = rest_json(
            cluster,
            node.http,
            token,
            "GET",
            "/api/v1/cluster/ranges",
            None,
        )
        .await;
        if ranges["ranges"][1]["leaseEpoch"].as_u64().is_some() {
            return;
        }
        assert!(
            start.elapsed() < PATIENCE,
            "range 2 never ran an epoch lease: {ranges}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The first key of range 2, as `node` lists it.
async fn range_2_start(cluster: &Cluster, node: &Daemon, token: &str) -> Vec<u8> {
    let (_, ranges) = rest_json(
        cluster,
        node.http,
        token,
        "GET",
        "/api/v1/cluster/ranges",
        None,
    )
    .await;
    let h = ranges["ranges"][1]["startKey"].as_str().unwrap().to_owned();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// The key of `shop.items` document `id` (hash-sharded), in the collection of `split`.
fn doc_key_of(split: &[u8], id: i64) -> Vec<u8> {
    let (db_id, coll_id) = collection_of(split);
    rustegon_doc::keyspace::document_key(
        db_id,
        coll_id,
        rustegon_doc::keyspace::ShardHash::Hashed,
        &Value::Int64(id),
    )
    .unwrap()
}

/// ADR-034 / FR-TLS-001: cluster mode refuses plain text at startup.
#[test]
fn fr_tls_001_cluster_mode_without_tls_is_refused() {
    let cluster = Cluster::new(&[]);
    let out = cluster
        .command(1, &["--set", "security.tls=false"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("TLS is mandatory in cluster mode"),
        "{stderr}"
    );
    assert!(!cluster.dir(1).join("data").join("store").exists());
}

/// FR-REP-004 / PD-361: a lease too short for the clock margin is refused at startup, before
/// the store opens (replication.md §4 "Clocks").
#[test]
fn fr_rep_004_lease_shorter_than_four_clock_offsets_is_refused() {
    let cluster = Cluster::new(&[]);
    let out = cluster
        .command(1, &["--set", "raft.lease_duration_ms=1999"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("raft.lease_duration_ms"), "{stderr}");
    assert!(!cluster.dir(1).join("data").join("store").exists());
}

/// TC-TXN-009 / PD-411: a zero clock bound would leave the offset monitor nothing to measure
/// (no round trip fits in it), i.e. it would be off; cluster mode refuses it at startup.
#[test]
fn tc_txn_009_zero_clock_bound_is_refused_in_cluster_mode() {
    let cluster = Cluster::new(&[]);
    let out = cluster
        .command(1, &["--set", "cluster.max_clock_offset_ms=0"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("cluster.max_clock_offset_ms = 0"),
        "{stderr}"
    );
    assert!(!cluster.dir(1).join("data").join("store").exists());
}

/// FR-CON-004 / PD-301: a write on a leader whose peers died ends at the request's deadline
/// with an unknown outcome (RGN-2006 for the commit, RGN-3002 for an earlier proposal) instead
/// of waiting for a quorum that never comes back. The slow tick keeps the leader from stepping
/// down (check-quorum) before the deadline, and the long lease keeps it the leaseholder, so the
/// proposal is accepted and left waiting (with the 3 s default the lease may run out first:
/// RGN-3001 instead).
#[test]
fn fr_con_004_request_deadline_ends_the_wait_on_a_cut_off_leader() {
    let cluster = Cluster::new(&["raft.tick_interval_ms=500", "raft.lease_duration_ms=9000"]);
    let mut nodes: Vec<Option<Daemon>> = NODES.iter().map(|&id| Some(cluster.start(id))).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (first, channel, token) = leader(&cluster, &live).await;
        let leader_id = live[first].id;
        create_shop(&channel, &token).await;
        insert(&channel, &token, 1).await;
        drop(live);
        for node in &mut nodes {
            if node.as_ref().is_some_and(|n| n.id != leader_id) {
                node.take().unwrap().kill();
            }
        }
        // Over REST: a gRPC client times the call out itself at the deadline it sends.
        let http = nodes
            .iter()
            .flatten()
            .find(|n| n.id == leader_id)
            .unwrap()
            .http;
        let started = Instant::now();
        let (status, body) = tokio::time::timeout(
            Duration::from_secs(30),
            rest_insert(&cluster, http, &token, 2, Duration::from_secs(2)),
        )
        .await
        .expect("the request hung past its deadline");
        let waited = started.elapsed();
        // The replica's answer at the deadline, not the executor's RGN-5006: the closure itself
        // stopped waiting.
        assert!(
            [r#""code":2006"#, r#""code":3002"#]
                .iter()
                .any(|code| body.contains(code)),
            "outcome unknown expected: {status}\n{body}"
        );
        assert!(
            waited >= Duration::from_secs(2) && waited < Duration::from_secs(15),
            "waited {waited:?}"
        );
    });
}

/// One REST call with a JSON body (or none) and the session `token`; returns the HTTP status
/// and the JSON body.
async fn rest_json(
    cluster: &Cluster,
    addr: SocketAddr,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, serde_json::Value) {
    let text = rest_raw(cluster, addr, token, method, path, body).await;
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let json = text
        .split_once("\r\n\r\n")
        .and_then(|(_, b)| {
            // A chunked body: the JSON object is between the first `{` and the last `}`.
            let (start, end) = (b.find('{')?, b.rfind('}')?);
            serde_json::from_str(&b[start..=end]).ok()
        })
        .unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// One HTTP/1.1 request over TLS; the whole response, status line included.
async fn rest_raw(
    cluster: &Cluster,
    addr: SocketAddr,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> String {
    let mut config = (*cluster.client_config()).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let conn: Box<dyn Connection> = TokioNetwork.connect(addr).await.unwrap();
    let mut stream = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), conn)
        .await
        .unwrap();
    let body = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
         X-RGN-Timeout-Ms: 60000\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

/// `(status, epoch)` of node `node`'s liveness in a `GET /cluster/members` answer.
fn liveness_in(members: &serde_json::Value, node: u64) -> Option<(String, u64)> {
    let member = members["members"]
        .as_array()?
        .iter()
        .find(|m| m["nodeId"].as_u64() == Some(node))?;
    let liveness = &member["liveness"];
    Some((
        liveness["status"].as_str()?.to_owned(),
        liveness["epoch"].as_u64()?,
    ))
}

/// Polls `GET /cluster/members` on `on` until `done` holds for node `node`'s liveness;
/// returns it.
async fn await_liveness(
    cluster: &Cluster,
    on: &Daemon,
    token: &str,
    node: u64,
    what: &str,
    done: impl Fn(&str, u64) -> bool,
) -> (String, u64) {
    let start = Instant::now();
    loop {
        let (status, body) = rest_json(
            cluster,
            on.http,
            token,
            "GET",
            "/api/v1/cluster/members",
            None,
        )
        .await;
        if status == 200
            && let Some((s, epoch)) = liveness_in(&body, node)
            && done(&s, epoch)
        {
            return (s, epoch);
        }
        assert!(
            start.elapsed() < PATIENCE,
            "node {} never saw node {node} {what}: {status} {body}",
            on.id
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// TC-REP-021 (distributed-architecture.md §2 "Liveness", FR-REP-002, PD-630…PD-633): on three
/// `rustegond`, every node's record in range 1 is live as every node sees it. A node that does
/// not lead is killed: within the 3 s expiry (DEC-038) (plus a polling slack) a survivor sees it no longer
/// live (suspect: 5 min from dead), while the survivors stay live. Restarted, it is live again
/// under a higher epoch, as the survivor and itself see it.
#[test]
fn tc_rep_021_killed_node_stops_being_live_and_returns_with_a_higher_epoch() {
    /// Expiry of a record after its last heartbeat (spec, not a setting) plus room for the
    /// polling and a loaded host.
    const NOT_LIVE_WITHIN: Duration = Duration::from_secs(3 + 3);
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Option<Daemon>> = NODES.iter().map(|&id| Some(cluster.start(id))).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (leading, _, token) = leader(&cluster, &live).await;
        let leader_id = live[leading].id;
        let victim = NODES.into_iter().find(|&n| n != leader_id).unwrap();
        let mut epochs = Vec::new();
        for &on in &live {
            for &node in &NODES {
                let (_, epoch) =
                    await_liveness(&cluster, on, &token, node, "live", |s, _| s == "live").await;
                epochs.push((node, epoch));
            }
        }
        let before = epochs
            .iter()
            .filter(|(n, _)| *n == victim)
            .map(|(_, e)| *e)
            .max()
            .unwrap();
        drop(live);

        let index = usize::try_from(victim - 1).unwrap();
        nodes[index].take().unwrap().kill();
        let killed = Instant::now();
        let observer = nodes.iter().flatten().find(|n| n.id == leader_id).unwrap();
        let (status, _) = await_liveness(&cluster, observer, &token, victim, "not live", |s, _| {
            s != "live"
        })
        .await;
        let took = killed.elapsed();
        assert_eq!(status, "suspect", "dead only after time_until_store_dead");
        assert!(
            took <= NOT_LIVE_WITHIN,
            "node {victim} still live {took:?} after it was killed"
        );
        // Survivors stay live under the epoch they held: the observer's view of another node
        // is refreshed after each of its own heartbeats, so under a loaded host a survivor may
        // look suspect for a moment (1.5 s / 3 s since DEC-038); what must not happen is an
        // epoch increment of a node that kept heartbeating (ADR-045, PD-632).
        for &node in NODES.iter().filter(|&&n| n != victim) {
            let held = epochs
                .iter()
                .filter(|(n, _)| *n == node)
                .map(|(_, e)| *e)
                .max()
                .unwrap();
            let (_, epoch) =
                await_liveness(&cluster, observer, &token, node, "live", |s, _| s == "live").await;
            assert_eq!(epoch, held, "survivor {node} lost its epoch");
        }

        nodes[index] = Some(cluster.start(victim));
        let observer = nodes.iter().flatten().find(|n| n.id == leader_id).unwrap();
        let (_, after) =
            await_liveness(&cluster, observer, &token, victim, "live again", |s, e| {
                s == "live" && e > before
            })
            .await;
        let restarted = nodes[index].as_ref().unwrap();
        await_liveness(
            &cluster,
            restarted,
            &token,
            victim,
            "its own epoch",
            |s, e| s == "live" && e == after,
        )
        .await;
    });
    for node in nodes.into_iter().flatten() {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// `node id → role` of a `GET /cluster/members` answer.
fn roles(members: &serde_json::Value) -> Vec<(u64, String)> {
    members["members"]
        .as_array()
        .unwrap_or_else(|| panic!("no members: {members}"))
        .iter()
        .map(|m| {
            (
                m["nodeId"].as_u64().unwrap(),
                m["role"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn role_list(pairs: &[(u64, &str)]) -> Vec<(u64, String)> {
    pairs.iter().map(|(id, r)| (*id, (*r).to_owned())).collect()
}

/// FR-REP-001 / PD-380: node 1 initializes a cluster (`cluster.bootstrap = "init"`) and is its
/// single voter; nodes 2 and 3 start waiting (`join`). Through the membership API on the leader
/// they are added (learner, then voter once caught up) and listed; a follower answers the list
/// but refuses changes (RGN-3001); the leader refuses to remove itself. Once the initializer
/// dies the two joiners elect a leader holding the acknowledged writes, which removes node 1
/// and keeps accepting writes with the two voters left.
#[test]
#[allow(clippy::too_many_lines)] // One scenario across a failover: splitting it hides the sequence.
fn fr_rep_001_cluster_init_join_list_and_remove_through_the_membership_api() {
    let cluster = Cluster::new(&[]);
    let start = |id: u64, bootstrap: &str| {
        let flag = format!("cluster.bootstrap={bootstrap}");
        Daemon::spawn(id, cluster.command(id, &["--set", &flag]))
    };
    let first = start(1, "init");
    let mut joiners: Vec<Daemon> = vec![start(2, "join"), start(3, "join")];
    runtime().block_on(async {
        // Only the initializer can lead: it is the only voter.
        let (_, channel, token) = leader(&cluster, &[&first]).await;
        let members = rest_json(
            &cluster,
            first.http,
            &token,
            "GET",
            "/api/v1/cluster/members",
            None,
        )
        .await;
        assert_eq!(members.0, 200, "{}", members.1);
        assert_eq!(
            roles(&members.1),
            role_list(&[(1, "voter"), (2, "none"), (3, "none")])
        );
        assert_eq!(members.1["leaderId"], 1);

        create_shop(&channel, &token).await;
        insert(&channel, &token, 1).await;
        for id in [2, 3] {
            let (status, body) = rest_json(
                &cluster,
                first.http,
                &token,
                "PUT",
                &format!("/api/v1/cluster/members/{id}"),
                Some(r#"{"role":"voter"}"#),
            )
            .await;
            assert_eq!(status, 200, "adding node {id}: {body}");
        }
        let members = rest_json(
            &cluster,
            first.http,
            &token,
            "GET",
            "/api/v1/cluster/members",
            None,
        )
        .await;
        assert_eq!(
            roles(&members.1),
            role_list(&[(1, "voter"), (2, "voter"), (3, "voter")])
        );
        insert(&channel, &token, 2).await;

        // A follower lists the configuration it applied and refuses changes.
        let follower = joiners[0].http;
        let start = Instant::now();
        loop {
            let (status, body) = rest_json(
                &cluster,
                follower,
                &token,
                "GET",
                "/api/v1/cluster/members",
                None,
            )
            .await;
            if status == 200
                && roles(&body) == role_list(&[(1, "voter"), (2, "voter"), (3, "voter")])
            {
                assert_eq!(body["nodeId"], 2);
                break;
            }
            assert!(start.elapsed() < PATIENCE, "follower view: {status} {body}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let (status, body) = rest_json(
            &cluster,
            follower,
            &token,
            "DELETE",
            "/api/v1/cluster/members/3",
            None,
        )
        .await;
        assert_eq!(body["error"]["code"], 3001, "{status} {body}");
        // The leader does not remove itself.
        let (status, body) = rest_json(
            &cluster,
            first.http,
            &token,
            "DELETE",
            "/api/v1/cluster/members/1",
            None,
        )
        .await;
        assert_eq!(body["error"]["code"], 2009, "{status} {body}");
        assert_eq!(body["error"]["details"]["reason"], "leader");
        // A node missing from the peer list cannot be added.
        let (_, body) = rest_json(
            &cluster,
            first.http,
            &token,
            "PUT",
            "/api/v1/cluster/members/9",
            Some(r#"{"role":"voter"}"#),
        )
        .await;
        assert_eq!(body["error"]["code"], 1001, "{body}");
        drop(channel);

        // The initializer dies: the joiners are real voters with the data.
        first.kill();
        let live: Vec<&Daemon> = joiners.iter().collect();
        let (index, channel, token) = leader(&cluster, &live).await;
        let new_leader = live[index].http;
        assert!(found(&channel, &token, 1).await.unwrap());
        assert!(found(&channel, &token, 2).await.unwrap());
        let (status, body) = rest_json(
            &cluster,
            new_leader,
            &token,
            "DELETE",
            "/api/v1/cluster/members/1",
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            roles(&body),
            role_list(&[(1, "none"), (2, "voter"), (3, "voter")])
        );
        insert(&channel, &token, 3).await;
        assert!(found(&channel, &token, 3).await.unwrap());
    });
    for node in joiners.drain(..) {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// `GET /cluster/ranges` on `node`: the leaseholder it names for each range.
async fn leaseholders(cluster: &Cluster, node: &Daemon, token: &str) -> Vec<Option<u64>> {
    let (status, body) = rest_json(
        cluster,
        node.http,
        token,
        "GET",
        "/api/v1/cluster/ranges",
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body["ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["leaseholderId"].as_u64())
        .collect()
}

/// Moves range `range`'s lease to node `target` with the transfer API on its holder and waits
/// until every node names `target`.
async fn move_lease(cluster: &Cluster, nodes: &[Daemon], token: &str, range: u64, target: u64) {
    let index = usize::try_from(range - 1).unwrap();
    let start = Instant::now();
    loop {
        assert!(
            start.elapsed() < PATIENCE,
            "range {range} never moved to {target}"
        );
        let holder = leaseholders(cluster, &nodes[0], token).await[index];
        if holder == Some(target) {
            break;
        }
        let Some(holder) = holder.and_then(|h| nodes.iter().find(|n| n.id == h)) else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let body = format!(r#"{{"targetNodeId":{target}}}"#);
        let path = format!("/api/v1/cluster/ranges/{range}/lease");
        let (status, answer) =
            rest_json(cluster, holder.http, token, "POST", &path, Some(&body)).await;
        if status != 200 {
            // 3002: the target is catching up; 3001: the lease moved meanwhile.
            assert!(
                matches!(answer["error"]["code"].as_u64(), Some(3001 | 3002)),
                "{status} {answer}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    for node in nodes {
        while leaseholders(cluster, node, token).await[index] != Some(target) {
            assert!(start.elapsed() < PATIENCE, "node {} disagrees", node.id);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// An insert of `{_id: id}` into `db.items`, in transaction `txn` if given.
fn insert_into(db: &str, id: i64, token: &str, txn: Option<&str>) -> Request<pb::InsertRequest> {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    authed(
        pb::InsertRequest {
            database: db.into(),
            collection: "items".into(),
            documents: vec![pb::Document {
                rdoc: rdoc::encode(&d).unwrap(),
            }],
            txn_id: txn.map(str::to_owned),
            ..pb::InsertRequest::default()
        },
        token,
    )
}

/// Whether `db.items` document `id` is visible through `channel` (a linearizable read).
async fn found_in(channel: &Channel, token: &str, db: &str, id: i64) -> bool {
    DocumentServiceClient::new(channel.clone())
        .get(authed(
            pb::GetRequest {
                database: db.into(),
                collection: "items".into(),
                id: Some(pb::Value {
                    rdoc_value: rdoc::encode_value(&Value::Int64(id)).unwrap(),
                }),
                consistency: Some(pb::ReadConsistency {
                    level: pb::ReadConsistencyLevel::Linearizable as i32,
                    max_staleness_ms: None,
                }),
                ..pb::GetRequest::default()
            },
            token,
        ))
        .await
        .unwrap_or_else(|e| panic!("read of {db}/{id}: {e}"))
        .into_inner()
        .document
        .is_some()
}

/// Through `channel` (a gateway): a login, a write to each range and an explicit transaction
/// writing both, every write read back linearizably. Every call must succeed.
async fn serve_both_ranges(channel: &Channel, id: i64) {
    let token = login(channel)
        .await
        .unwrap_or_else(|e| panic!("login through the gateway: {e}"));
    let mut docs = DocumentServiceClient::new(channel.clone());
    for db in ["shop", "shop2"] {
        docs.insert(insert_into(db, id, &token, None))
            .await
            .unwrap_or_else(|e| panic!("insert {db}/{id}: {e}"));
        assert!(found_in(channel, &token, db, id).await, "{db}/{id}");
    }
    let mut txns = TransactionServiceClient::new(channel.clone());
    let txn = txns
        .begin(authed(pb::BeginRequest::default(), &token))
        .await
        .unwrap()
        .into_inner()
        .txn_id;
    for db in ["shop", "shop2"] {
        docs.insert(insert_into(db, id + 1, &token, Some(&txn)))
            .await
            .unwrap_or_else(|e| panic!("insert {db}/{} in the transaction: {e}", id + 1));
    }
    // Two ranges whose leaseholders differ: a parallel commit across them.
    txns.commit(authed(pb::CommitRequest { txn_id: txn }, &token))
        .await
        .unwrap_or_else(|e| panic!("commit through the gateway: {e}"));
    for db in ["shop", "shop2"] {
        assert!(
            found_in(channel, &token, db, id + 1).await,
            "{db}/{}",
            id + 1
        );
    }
}

/// Runs one RGQL statement through `channel` and drains its answer.
async fn execute(channel: &Channel, token: &str, statement: &str) -> Result<(), tonic::Status> {
    let mut stream = QueryServiceClient::new(channel.clone())
        .execute(authed(
            pb::ExecuteRequest {
                database: "shop".into(),
                query: Some(pb::execute_request::Query::Rgql(statement.into())),
                ..pb::ExecuteRequest::default()
            },
            token,
        ))
        .await?
        .into_inner();
    while stream.message().await?.is_some() {}
    Ok(())
}

/// Runs `statement`, retrying retryable refusals (a lease or leader moving meanwhile).
async fn execute_retrying(channel: &Channel, token: &str, statement: &str) {
    let start = Instant::now();
    loop {
        match execute(channel, token, statement).await {
            Ok(()) => return,
            Err(e) if retryable(&e) && start.elapsed() < PATIENCE => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => panic!("{statement}: {e}"),
        }
    }
}

/// Waits until every node lists `n` ranges.
async fn ranges_everywhere(cluster: &Cluster, nodes: &[&Daemon], token: &str, n: usize) {
    let start = Instant::now();
    for node in nodes {
        while leaseholders(cluster, node, token).await.len() != n {
            assert!(
                start.elapsed() < PATIENCE,
                "node {} never listed {n} ranges",
                node.id
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// TC-MM-007 on a split store (FR-MM-001, AC-MM-002; PD-550…PD-556, PD-570): three `rustegond`;
/// `ALTER COLLECTION shop2.items SPLIT AT (1)` splits the store at runtime into two ranges
/// (lane ST; the experimental static pre-split it replaced is retired); range 1's lease on
/// node 1, range 2's on node 2. Every node, as a gateway, logs a client in (a session write in
/// range 1), writes and reads back a document of each database linearizably, and commits an
/// explicit transaction writing both: every call succeeds, no `RGN-3001` reaches the client
/// while the leases are stable. Then range 2's lease moves to node 3 and every gateway serves
/// both again (stale routes are refused by the old holder and rerouted).
#[test]
fn tc_mm_007_split_store_routes_every_key_to_its_leaseholder() {
    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        for db in ["shop", "shop2"] {
            SchemaServiceClient::new(channel.clone())
                .create_database(authed(
                    CreateDatabaseRequest {
                        name: db.into(),
                        ..CreateDatabaseRequest::default()
                    },
                    &token,
                ))
                .await
                .unwrap_or_else(|e| panic!("create {db}: {e}"));
            execute_retrying(&channel, &token, &format!("CREATE COLLECTION {db}.items")).await;
        }
        assert_eq!(leaseholders(&cluster, &nodes[0], &token).await.len(), 1);
        execute_retrying(
            &channel,
            &token,
            "ALTER COLLECTION shop2.items SPLIT AT (1)",
        )
        .await;
        ranges_everywhere(&cluster, &live, &token, 2).await;
        drop(live);
        move_lease(&cluster, &nodes, &token, 1, 1).await;
        move_lease(&cluster, &nodes, &token, 2, 2).await;
        let mut next = 7000;
        for node in &nodes {
            serve_both_ranges(&cluster.channel(node.grpc).await, next).await;
            next += 2;
        }
        move_lease(&cluster, &nodes, &token, 2, 3).await;
        for node in &nodes {
            serve_both_ranges(&cluster.channel(node.grpc).await, next).await;
            next += 2;
        }
        // Everything written is visible through every node.
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            for id in 7000..next {
                for db in ["shop", "shop2"] {
                    assert!(
                        found_in(&channel, &token, db, id).await,
                        "{db}/{id} on {}",
                        node.id
                    );
                }
            }
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// FR-CDC-004 / TC-REP-006 on a split cluster (PD-578 (a), PD-583; DEC-036): three
/// `rustegond`; `ALTER COLLECTION shop2.items SPLIT AT (5)` splits the store, range 1's lease
/// on node 1, range 2's on node 2, each published by its leaseholder's closed-timestamp task.
/// A change stream on `shop2.items` opened on node 3, which leads no range, delivers the
/// documents written through node 1 on both sides of the split (ids 1 and 7) with resolved
/// checkpoints, the events in commit order. Before PD-578 (a) the watch was refused on a split
/// store (`RGN-2009`, `reason = multi_range`).
#[test]
fn fr_cdc_004_change_stream_on_a_split_cluster_sees_every_range() {
    use rustegon_proto::v1::watch_response;

    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        SchemaServiceClient::new(channel.clone())
            .create_database(authed(
                CreateDatabaseRequest {
                    name: "shop2".into(),
                    ..CreateDatabaseRequest::default()
                },
                &token,
            ))
            .await
            .unwrap_or_else(|e| panic!("create shop2: {e}"));
        execute_retrying(&channel, &token, "CREATE COLLECTION shop2.items").await;
        execute_retrying(
            &channel,
            &token,
            "ALTER COLLECTION shop2.items SPLIT AT (5)",
        )
        .await;
        ranges_everywhere(&cluster, &live, &token, 2).await;
        drop(live);
        move_lease(&cluster, &nodes, &token, 1, 1).await;
        move_lease(&cluster, &nodes, &token, 2, 2).await;
        let gateway = cluster.channel(nodes[2].grpc).await;
        let request = pb::WatchRequest {
            scope: Some(pb::ChangeScope {
                database: "shop2".into(),
                collection: "items".into(),
            }),
            resolved_interval_ms: 200,
            ..pb::WatchRequest::default()
        };
        let start = Instant::now();
        // Retryable while a range has no closed timestamp on node 3 yet.
        let mut stream = loop {
            match ChangeStreamServiceClient::new(gateway.clone())
                .watch(authed(request.clone(), &token))
                .await
            {
                Ok(s) => break s.into_inner(),
                Err(e) if retryable(&e) && start.elapsed() < PATIENCE => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(e) => panic!("watch on node 3: {e}"),
            }
        };
        let writer = cluster.channel(nodes[0].grpc).await;
        for id in [1, 7] {
            DocumentServiceClient::new(writer.clone())
                .insert(insert_into("shop2", id, &token, None))
                .await
                .unwrap_or_else(|e| panic!("insert shop2/{id}: {e}"));
        }
        let mut ids = Vec::new();
        let mut commits = Vec::new();
        let mut checkpoints = 0;
        while ids.len() < 2 || checkpoints == 0 {
            assert!(start.elapsed() < PATIENCE, "events so far: {ids:?}");
            let item = tokio::time::timeout(Duration::from_secs(30), stream.message())
                .await
                .expect("an item within 30 s")
                .unwrap_or_else(|e| panic!("stream on node 3: {e}"))
                .expect("the stream stays open");
            match item.item {
                Some(watch_response::Item::Event(e)) => {
                    let id = rdoc::decode_value(&e.key.as_ref().unwrap().rdoc_value).unwrap();
                    ids.push(id);
                    let ts = e.commit_ts.unwrap_or_default();
                    commits.push((ts.wall_ns, ts.logical));
                }
                Some(watch_response::Item::Resolved(_)) => checkpoints += 1,
                _ => {}
            }
        }
        assert_eq!(ids, [Value::Int64(1), Value::Int64(7)]);
        assert!(commits.windows(2).all(|w| w[0] <= w[1]), "{commits:?}");
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// Inserts `shop.items/{id}` through `channel` until acknowledged: retryable refusals (a split
/// or a lease move in between) are retried; a retry that finds the document already there was
/// acknowledged before. `false` when the node is gone.
async fn insert_acknowledged(channel: &Channel, token: &str, id: i64) -> bool {
    insert_acknowledged_with(channel, id, || insert_into("shop", id, token, None)).await
}

/// As [`insert_acknowledged`], with the insert `request` builds. An insert whose commit
/// outcome is unknown (`RGN-2006`: a lease moved while it committed, e.g. by lease balancing)
/// is not acknowledged; it may still have committed, so the caller never reuses its id.
async fn insert_acknowledged_with(
    channel: &Channel,
    id: i64,
    request: impl Fn() -> Request<pb::InsertRequest>,
) -> bool {
    let start = Instant::now();
    loop {
        let answer = DocumentServiceClient::new(channel.clone())
            .insert(request())
            .await;
        match answer {
            Ok(_) => return true,
            Err(e) if e.code() == tonic::Code::AlreadyExists => return true,
            Err(e) if error_detail_of(&e).is_some_and(|d| d.code == 2006) => return false,
            Err(e) if retryable(&e) || e.code() == tonic::Code::Unavailable => {
                if start.elapsed() > PATIENCE {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => panic!("insert shop/{id}: {e}"),
        }
    }
}

/// Whether `shop.items/{id}` is visible through `channel`, retrying retryable errors (a node
/// restarting, an election).
async fn found_retrying(channel: &Channel, token: &str, id: i64) -> bool {
    let start = Instant::now();
    loop {
        let answer = DocumentServiceClient::new(channel.clone())
            .get(authed(
                pb::GetRequest {
                    database: "shop".into(),
                    collection: "items".into(),
                    id: Some(pb::Value {
                        rdoc_value: rdoc::encode_value(&Value::Int64(id)).unwrap(),
                    }),
                    consistency: Some(pb::ReadConsistency {
                        level: pb::ReadConsistencyLevel::Linearizable as i32,
                        max_staleness_ms: None,
                    }),
                    ..pb::GetRequest::default()
                },
                token,
            ))
            .await;
        match answer {
            Ok(r) => return r.into_inner().document.is_some(),
            Err(e)
                if (retryable(&e) || e.code() == tonic::Code::Unavailable)
                    && start.elapsed() < PATIENCE =>
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => panic!("read of shop/{id}: {e}"),
        }
    }
}

/// TC-SHD-001 and TC-SHD-003 at the process level (AC-SHD-002, FR-SHD-001; PD-570…PD-573):
/// three `rustegond`; a client writes documents through node 2 while another runs `ALTER
/// COLLECTION shop.items SPLIT AT (100), (200)` through node 3 (the split queue of the
/// leaseholder performs the splits, with range ids from the cluster's range id sequence).
/// Every node lists the three ranges; then node 1 is killed and restarted (it reopens the
/// ranges from its persisted descriptors) and node 3 is stopped and restarted. Every write
/// acknowledged before, during and after the splits is read back linearizably through every
/// gateway, and every gateway accepts new writes afterwards. A second `SPLIT AT` of a point
/// that is already a boundary is a no-op; a point of two values is refused (`RGN-1001`).
#[test]
fn tc_shd_001_split_at_under_load_keeps_every_write_across_restarts() {
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    let rt = runtime();
    let token = rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        token
    });
    let acked = rt.block_on(async {
        let writer_channel = cluster.channel(nodes[1].grpc).await;
        let split_channel = cluster.channel(nodes[2].grpc).await;
        let writer_token = token.clone();
        let writer = tokio::spawn(async move {
            let mut acked = Vec::new();
            for id in 0..300 {
                if insert_acknowledged(&writer_channel, &writer_token, id).await {
                    acked.push(id);
                }
            }
            acked
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        execute_retrying(
            &split_channel,
            &token,
            "ALTER COLLECTION shop.items SPLIT AT (100), (200)",
        )
        .await;
        let acked = writer.await.unwrap();
        assert_eq!(acked.len(), 300, "every write acknowledged");
        let live: Vec<&Daemon> = nodes.iter().collect();
        ranges_everywhere(&cluster, &live, &token, 3).await;
        // Idempotent; and the refusal of a malformed point.
        execute_retrying(
            &split_channel,
            &token,
            "ALTER COLLECTION shop.items SPLIT AT (100)",
        )
        .await;
        let refused = execute(
            &split_channel,
            &token,
            "ALTER COLLECTION shop.items SPLIT AT (1, 2)",
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{refused}");
        acked
    });
    // A crash of node 1 and a clean restart of node 3.
    nodes.remove(0).kill();
    nodes.insert(0, cluster.start(1));
    let third = nodes.remove(2);
    assert!(third.stop(), "node 3 stopped with an error");
    nodes.insert(2, cluster.start(3));
    rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        ranges_everywhere(&cluster, &live, &token, 3).await;
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            for id in &acked {
                assert!(
                    found_retrying(&channel, &token, *id).await,
                    "shop/{id} through node {}",
                    node.id
                );
            }
            let id = 1000 + i64::try_from(node.id).unwrap();
            assert!(insert_acknowledged(&channel, &token, id).await);
            assert!(found_retrying(&channel, &token, id).await);
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// The meta1 entries of node `id`'s store (PD-540 (d)), read from its engine while the node
/// is stopped: its replica of range 1.
fn meta1_of(cluster: &Cluster, id: u64) -> Vec<rustegon_cluster::range_desc::RangeDescriptor> {
    use rustegon_cluster::range_desc::MetaReader as _;

    let engine = rustegon_storage::LsmEngine::open(
        Arc::new(StdFileSystem),
        &cluster.dir(id).join("data").join("store").join("lsm"),
        rustegon_storage::EngineOptions::default(),
    )
    .unwrap();
    engine.scan_meta(&[], 100).unwrap()
}

/// Lowercase hex, as `GET /cluster/ranges` writes keys.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// PD-540 (d), PD-620, PD-621 at the process level (FR-SHD-001, distributed-architecture.md
/// §3): three `rustegond`; `ALTER COLLECTION shop.items SPLIT AT (10)` splits the store at
/// runtime; every node, as a gateway, reads and writes documents on both sides of the split.
/// With every node stopped, each node's replica of range 1 holds the same meta1 entries, which
/// are exactly the ranges the nodes listed (the split's update reached range 1's log). After
/// a crash of node 1 and a restart of all, the same holds, and every gateway still serves
/// every document.
#[test]
fn pd_540_meta1_in_range_1_follows_a_split_on_every_node_across_restarts() {
    // A fixed layout: only the requested split point changes it (DEC-037 turns automatic
    // splits and merges on by default).
    let cluster = Cluster::new(&["range.auto_split=false", "range.auto_merge=false"]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    let rt = runtime();
    let (token, starts) = rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        for id in 0..20 {
            assert!(insert_acknowledged(&channel, &token, id).await);
        }
        let split = cluster.channel(nodes[2].grpc).await;
        execute_retrying(&split, &token, "ALTER COLLECTION shop.items SPLIT AT (10)").await;
        ranges_everywhere(&cluster, &live, &token, 2).await;
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            for id in 0..20 {
                assert!(
                    found_retrying(&channel, &token, id).await,
                    "shop/{id} via {}",
                    node.id
                );
            }
            let id = 100 + i64::try_from(node.id).unwrap();
            assert!(insert_acknowledged(&channel, &token, id).await);
        }
        let starts = range_starts(&cluster, &nodes[0], &token).await;
        (token, starts)
    });
    let check = |nodes: Vec<Daemon>| {
        for node in nodes {
            let id = node.id;
            assert!(node.stop(), "node {id} stopped with an error");
        }
        let first = meta1_of(&cluster, 1);
        let mut listed: Vec<String> = first.iter().map(|d| hex(&d.start)).collect();
        listed.sort();
        let mut wanted = starts.clone();
        wanted.sort();
        assert_eq!(listed, wanted, "meta1 holds exactly the ranges listed");
        assert!(
            first
                .iter()
                .all(|d| d.generation > 1 || d.end.is_empty() && d.start.is_empty())
        );
        for id in [2, 3] {
            assert_eq!(meta1_of(&cluster, id), first, "meta1 of node {id}");
        }
    };
    check(nodes);
    nodes = NODES.iter().map(|&id| cluster.start(id)).collect();
    nodes.remove(0).kill();
    nodes.insert(0, cluster.start(1));
    rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        ranges_everywhere(&cluster, &live, &token, 2).await;
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            for id in (0..20).chain(101..=103) {
                assert!(
                    found_retrying(&channel, &token, id).await,
                    "shop/{id} via {}",
                    node.id
                );
            }
        }
    });
    check(nodes);
}

/// TC-SHD-001 with the load trigger (AC-SHD-002, FR-SHD-001; PD-572): three `rustegond` with a
/// small load threshold (`range.split_qps = 5` for `range.split_qps_secs = 2`); a client writes
/// documents through node 2 until the leaseholder's split queue has split the store by load
/// (at the median of the sampled request keys that give a split point, a document key). Every
/// node then lists the same ranges, and every acknowledged write is read back linearizably
/// through every gateway.
#[test]
fn tc_shd_001_load_split_under_a_write_load_keeps_every_write() {
    let cluster = Cluster::new(&[
        "range.auto_split=true",
        "range.split_qps=5",
        "range.split_qps_secs=2",
        // Splits only: merges of the load split's ranges are not what this test checks, and
        // the default merge_qps above a split_qps of 5 is refused at start (PD-594 (b)).
        "range.auto_merge=false",
    ]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        let writer = cluster.channel(nodes[1].grpc).await;
        let start = Instant::now();
        let mut acked = Vec::new();
        let mut id = 0;
        while leaseholders(&cluster, &nodes[0], &token).await.len() < 2 {
            assert!(
                start.elapsed() < PATIENCE,
                "no load split after {id} writes"
            );
            for _ in 0..20 {
                if insert_acknowledged(&writer, &token, id).await {
                    acked.push(id);
                }
                id += 1;
            }
        }
        // A few more writes across the new ranges.
        for _ in 0..20 {
            if insert_acknowledged(&writer, &token, id).await {
                acked.push(id);
            }
            id += 1;
        }
        let n = leaseholders(&cluster, &nodes[0], &token).await.len();
        assert!(n >= 2, "{n} ranges");
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            for id in &acked {
                assert!(
                    found_retrying(&channel, &token, *id).await,
                    "shop/{id} through node {}",
                    node.id
                );
            }
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// An insert of `{_id: id, pad: <bytes characters>}` into `shop.items`; `pad` is pseudo-random
/// (xorshift from `id`), so that compression does not shrink the SST files.
fn padded_insert(id: i64, token: &str, bytes: usize) -> Request<pb::InsertRequest> {
    let mut x = u64::try_from(id)
        .unwrap()
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        | 1;
    let pad: String = (0..bytes)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'a' + u8::try_from(x % 26).unwrap())
        })
        .collect();
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    d.insert("pad", Value::String(pad));
    authed(
        pb::InsertRequest {
            database: "shop".into(),
            collection: "items".into(),
            documents: vec![pb::Document {
                rdoc: rdoc::encode(&d).unwrap(),
            }],
            ..pb::InsertRequest::default()
        },
        token,
    )
}

/// TC-SHD-001 with the size trigger (AC-SHD-002, FR-SHD-001; PD-577): three `rustegond` with
/// `range.max_bytes` = 1 MiB and 1 MiB memtables (the size counts SST files only, so the
/// memtables must flush); a client writes 8 KiB documents through node 2 until the leaseholder's
/// split queue has split the store by size. Every node then lists the same ranges, and every
/// acknowledged write is read back linearizably through every gateway.
#[test]
fn tc_shd_001_size_split_after_flushes_keeps_every_write() {
    let cluster = Cluster::new(&[
        "range.auto_split=true",
        "range.max_bytes=1048576",
        "storage.memtable_size=1048576",
        "range.queue_interval_ms=250",
    ]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        let writer = cluster.channel(nodes[1].grpc).await;
        let start = Instant::now();
        let mut acked = Vec::new();
        let mut id = 0;
        while leaseholders(&cluster, &nodes[0], &token).await.len() < 2 {
            assert!(
                start.elapsed() < PATIENCE,
                "no size split after {id} writes"
            );
            for _ in 0..20 {
                if insert_acknowledged_with(&writer, id, || padded_insert(id, &token, 8 << 10))
                    .await
                {
                    acked.push(id);
                }
                id += 1;
            }
        }
        // Most of the 1 MiB was written by this client before the split: the size rule, not
        // the load one (off at its default 2 500 QPS; the size-split metric below says so).
        // Range 1 also holds the catalog, the sessions and one liveness version per node every
        // 1.5 s (DEC-038, three times as many as with 4.5 s), so a slow run splits a few
        // writes before 128 (seen at 120 in full workspace runs, lane LE).
        assert!(acked.len() >= 96, "split after {} writes", acked.len());
        let n = leaseholders(&cluster, &nodes[0], &token).await.len();
        ranges_everywhere(&cluster, &live, &token, n).await;
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            for id in &acked {
                assert!(
                    found_retrying(&channel, &token, *id).await,
                    "shop/{id} through node {}",
                    node.id
                );
            }
        }
        let size_splits: u64 = sum_metric(
            &cluster,
            &nodes,
            &token,
            "rustegon_range_splits_total{trigger=\"size\"}",
        )
        .await;
        assert!(size_splits >= 1, "{size_splits} size splits");
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// The sum over `nodes` of the sample `sample` (name and labels as printed) of `/metrics`.
async fn sum_metric(cluster: &Cluster, nodes: &[Daemon], token: &str, sample: &str) -> u64 {
    let mut sum = 0;
    for node in nodes {
        let text = rest_raw(cluster, node.http, token, "GET", "/metrics", None).await;
        let value = text
            .lines()
            .find_map(|l| l.strip_prefix(sample)?.trim().parse::<u64>().ok())
            .unwrap_or_else(|| panic!("no {sample} on node {}: {text}", node.id));
        sum += value;
    }
    sum
}

/// The start keys (hex) of the ranges `node` lists.
async fn range_starts(cluster: &Cluster, node: &Daemon, token: &str) -> Vec<String> {
    let (status, body) = rest_json(
        cluster,
        node.http,
        token,
        "GET",
        "/api/v1/cluster/ranges",
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body["ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["startKey"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// TC-SHD-002 at the process level (AC-SHD-002, FR-SHD-001; PD-574 (a), PD-577, PD-590,
/// PD-592): three `rustegond` with load splits and merges on and short thresholds
/// (`range.merge_after_secs = 2`, `range.merge_qps = 100`). `ALTER COLLECTION shop.items SPLIT
/// AT (1000000)` makes a requested split point; a client then writes documents through node 2
/// until a load split cuts the store again. Once the writes stop, the small, cold ranges of the
/// load splits merge back (their leases brought onto one node by the merge queue if lease
/// balancing had spread them), while the requested split point stays a boundary: every node
/// lists exactly the ranges of after the `SPLIT AT`. Every acknowledged write is read back
/// linearizably through every gateway, every gateway takes new writes, the requested point is
/// still a boundary after them, and `rustegon_range_merges_total` counted the merges.
#[test]
fn tc_shd_002_small_cold_ranges_merge_but_never_across_a_requested_split_point() {
    let cluster = Cluster::new(&[
        "range.auto_split=true",
        "range.split_qps=5",
        "range.split_qps_secs=2",
        "range.auto_merge=true",
        // Range 1 also serves the system keyspace (sessions, the catalog, the queues' own
        // reads of the split points): cold below 50 QPS, not 2.
        "range.merge_qps=100",
        // A split_qps of 5 sits below range 1's own system load; merges need 100 (PD-594 (b)).
        "range.allow_merge_qps_above_split_qps=true",
        "range.merge_after_secs=2",
        "range.queue_interval_ms=500",
    ]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        execute_retrying(
            &channel,
            &token,
            "ALTER COLLECTION shop.items SPLIT AT (1000000)",
        )
        .await;
        ranges_everywhere(&cluster, &live, &token, 2).await;
        let sticky = range_starts(&cluster, &nodes[0], &token).await;
        let writer = cluster.channel(nodes[1].grpc).await;
        let start = Instant::now();
        let mut acked = Vec::new();
        let mut id = 0;
        while leaseholders(&cluster, &nodes[0], &token).await.len() < 3 {
            assert!(
                start.elapsed() < PATIENCE,
                "no load split after {id} writes"
            );
            for _ in 0..20 {
                if insert_acknowledged(&writer, &token, id).await {
                    acked.push(id);
                }
                id += 1;
            }
        }
        // Quiet: the ranges of the load split go cold and merge; the requested point stays.
        let start = Instant::now();
        for node in &nodes {
            while range_starts(&cluster, node, &token).await != sticky {
                assert!(
                    start.elapsed() < PATIENCE,
                    "node {} lists {:?}, expected {sticky:?}",
                    node.id,
                    range_starts(&cluster, node, &token).await
                );
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        let merges = sum_metric(&cluster, &nodes, &token, "rustegon_range_merges_total").await;
        assert!(merges >= 1, "{merges} merges");
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            for id in &acked {
                assert!(
                    found_retrying(&channel, &token, *id).await,
                    "shop/{id} through node {}",
                    node.id
                );
            }
            let id = 2_000_000 + i64::try_from(node.id).unwrap();
            assert!(insert_acknowledged(&channel, &token, id).await);
            assert!(found_retrying(&channel, &token, id).await);
        }
        // The requested split point is still a boundary (the reads and writes above may have
        // split by load again: `split_qps` is 5).
        let starts = range_starts(&cluster, &nodes[0], &token).await;
        assert!(starts.contains(&sticky[1]), "{starts:?}, {sticky:?}");
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// An HLC timestamp of the API as `(wall_ns, logical)`, ordered as the HLC orders them.
type Ts = (u64, u32);

fn ts_of(ts: Option<&pb::HlcTimestamp>) -> Ts {
    ts.map_or((0, 0), |t| (t.wall_ns, t.logical))
}

/// What a change stream on `shop.items` delivered, checked as it arrives: a resolved
/// checkpoint never goes backward, and no event is at or below a checkpoint delivered before
/// it (the closed-timestamp promise as a client sees it, FR-CDC-004).
#[derive(Default)]
struct Followed {
    /// The highest resolved timestamp delivered and the resume token of its checkpoint.
    resolved: Ts,
    token: Vec<u8>,
    /// Commit timestamp of every document id an event named.
    events: std::collections::BTreeMap<i64, Ts>,
    checkpoints: usize,
    /// Streams cut by a transport reset (`INTERNAL`, h2 reset), resumed: a stream forwarded to
    /// a leaseholder that crashed (PD-691).
    resets: usize,
    /// Broken promises (empty when every check held).
    broken: Vec<String>,
}

/// Follows the change stream of `shop.items` through `channel`, from `seen`'s last checkpoint
/// (now when none), resuming from the last checkpoint after a retryable error, until aborted.
async fn follow(channel: Channel, token: String, seen: Arc<Mutex<Followed>>) {
    use rustegon_proto::v1::watch_response;

    let transient = |e: &tonic::Status| retryable(e) || e.code() == tonic::Code::Unavailable;
    loop {
        let request = pb::WatchRequest {
            scope: Some(pb::ChangeScope {
                database: "shop".into(),
                collection: "items".into(),
            }),
            resolved_interval_ms: 500,
            resume_token: seen.lock().unwrap().token.clone(),
            ..pb::WatchRequest::default()
        };
        let answer = ChangeStreamServiceClient::new(channel.clone())
            .watch(authed(request, &token))
            .await;
        let mut stream = match answer {
            Ok(s) => s.into_inner(),
            Err(e) if transient(&e) => {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            Err(e) => {
                seen.lock().unwrap().broken.push(format!("watch: {e}"));
                return;
            }
        };
        loop {
            let item = match stream.message().await {
                Ok(Some(item)) => item,
                Ok(None) => break,
                Err(e) if transient(&e) => break,
                Err(e) if e.code() == tonic::Code::Internal && e.message().contains("h2") => {
                    seen.lock().unwrap().resets += 1;
                    break;
                }
                Err(e) => {
                    seen.lock().unwrap().broken.push(format!("stream: {e}"));
                    return;
                }
            };
            let mut s = seen.lock().unwrap();
            match item.item {
                Some(watch_response::Item::Event(e)) => {
                    let key = rdoc::decode_value(&e.key.as_ref().unwrap().rdoc_value).unwrap();
                    let Value::Int64(id) = key else {
                        panic!("event key {key:?}")
                    };
                    let at = ts_of(e.commit_ts.as_ref());
                    if at <= s.resolved {
                        let resolved = s.resolved;
                        s.broken.push(format!(
                            "event {id} at {at:?}, at or below the resolved {resolved:?}"
                        ));
                    }
                    if let Some(before) = s.events.insert(id, at)
                        && before != at
                    {
                        s.broken.push(format!(
                            "event {id} at {at:?}, delivered at {before:?} before"
                        ));
                    }
                }
                Some(watch_response::Item::Resolved(r)) => {
                    let at = ts_of(r.resolved_ts.as_ref());
                    if at < s.resolved {
                        let resolved = s.resolved;
                        s.broken
                            .push(format!("resolved went back from {resolved:?} to {at:?}"));
                    } else {
                        s.resolved = at;
                        s.token = r.resume_token;
                    }
                    s.checkpoints += 1;
                }
                _ => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Waits until `seen` holds an event of every id of `ids` and a checkpoint above all of them.
async fn followed_past(seen: &Mutex<Followed>, ids: &[i64]) {
    let start = Instant::now();
    loop {
        {
            let s = seen.lock().unwrap();
            let missing: Vec<i64> = ids
                .iter()
                .copied()
                .filter(|id| !s.events.contains_key(id))
                .collect();
            let last = s.events.values().max().copied().unwrap_or_default();
            if missing.is_empty() && s.resolved > last {
                return;
            }
            assert!(
                start.elapsed() < PATIENCE,
                "stream: missing {missing:?}, resolved {:?}, last event {last:?}, broken {:?}",
                s.resolved,
                s.broken
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Waits until every node of `nodes` lists at least `n` ranges.
async fn ranges_at_least(cluster: &Cluster, nodes: &[&Daemon], token: &str, n: usize) {
    let start = Instant::now();
    for node in nodes {
        while leaseholders(cluster, node, token).await.len() < n {
            assert!(
                start.elapsed() < PATIENCE,
                "node {} lists no range",
                node.id
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// The holder of range `range` as `node` lists it, if any.
async fn holder_of(cluster: &Cluster, node: &Daemon, token: &str, range: u64) -> Option<u64> {
    let (status, body) = rest_json(
        cluster,
        node.http,
        token,
        "GET",
        "/api/v1/cluster/ranges",
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body["ranges"]
        .as_array()?
        .iter()
        .find(|r| r["rangeId"].as_u64() == Some(range))?["leaseholderId"]
        .as_u64()
}

/// Commits `txn` through `channel`: `Some(true)` committed, `Some(false)` refused (it wrote
/// nothing), `None` outcome unknown (`RGN-2006`, a deadline, a node gone). For a transaction
/// never asked to commit before only: `RGN-1030` (its coordinator, on the leaseholder the
/// client's calls were forwarded to, is gone with its registry, PD-480) is a refusal, as such
/// a transaction never commits (its record expires and is aborted, PD-121).
async fn commit_outcome(channel: &Channel, token: &str, txn: &str) -> Option<bool> {
    let answer = TransactionServiceClient::new(channel.clone())
        .commit(authed(
            pb::CommitRequest {
                txn_id: txn.to_owned(),
            },
            token,
        ))
        .await;
    match answer {
        Ok(_) => Some(true),
        Err(e)
            if matches!(
                e.code(),
                tonic::Code::DeadlineExceeded | tonic::Code::Unavailable
            ) || error_detail_of(&e).is_some_and(|d| d.code == 2006) =>
        {
            None
        }
        Err(e) if error_detail_of(&e).is_some_and(|d| d.retryable || d.code == 1030) => Some(false),
        Err(e) => panic!("commit of {txn}: {e}"),
    }
}

/// The closed timestamp of range 1 in node `id`'s engine, read while the node is down.
fn closed_of_range_1(cluster: &Cluster, id: u64) -> Option<Ts> {
    let engine = rustegon_storage::LsmEngine::open(
        Arc::new(StdFileSystem),
        &cluster.dir(id).join("data").join("store").join("lsm"),
        rustegon_storage::EngineOptions::default(),
    )
    .unwrap();
    rustegon_cluster::closed_ts::read_closed(&engine, 1)
        .unwrap()
        .map(|t| (t.wall, t.logical))
}

/// TC-SHD-004 at the process level (PD-582; FR-CDC-004, FR-SHD-001, AC-SHD-002): restart
/// after a merge, on three `rustegond` with load splits and merges on and short thresholds.
/// A change stream on `shop.items` through node 3 runs throughout, resumed from its last
/// checkpoint whenever it breaks (`follow` checks every item: resolved never goes backward, no
/// event at or below a resolved timestamp delivered before it).
/// 1. Writes through node 2 until a load split; then transactions T1 and T3 write `_id` -1
///    and -2 (the smallest keys of the collection, shard key `range(_id)`: the left range of
///    the merge) and transaction T2 reads, all through node 3, open and heartbeated.
/// 2. Once quiet, the two ranges merge into range 1; the intents sit in it below the right
///    range's closed timestamp (the merge keeps the smaller one plus `merge_floor`). T3
///    commits (above the floor) or is refused (retryable: the PD-582 cost).
/// 3. (a) The merged range's leaseholder (moved off node 3 first) is killed and restarted.
///    The transactions' coordinator was on it (calls are forwarded to range 1's leaseholder,
///    PD-480): T1's commit and T2's write of a key of the former right range are refused
///    (`RGN-1030`), or commit above the floor if a coordinator survived; their abandoned
///    keys are read (a reader aborts the expired transaction: its intent would hold the
///    resolved timestamp, PD-692); every node then takes a write.
/// 4. (b) More writes after the stream's last checkpoint, then all three nodes are killed and
///    restarted; the stream resumes from that checkpoint on the restarted node 3 and must
///    deliver every write acknowledged after it, above it; every node takes a write.
///
/// Then every acknowledged write (and a committed T1/T2/T3) is read through every node, a scan
/// counts exactly the documents found (no duplicate), nothing refused is there, and range 1's
/// persisted closed timestamp on each node is at or above what it was after the crash.
#[test]
#[allow(clippy::too_many_lines)] // One scenario: split, merge, two restarts.
fn tc_shd_004_restart_after_a_merge_keeps_every_write_and_the_closed_timestamp() {
    let cluster = Cluster::new(&[
        "range.auto_split=true",
        "range.split_qps=5",
        "range.split_qps_secs=2",
        "range.auto_merge=true",
        "range.merge_qps=100",
        // A split_qps of 5 sits below range 1's own system load; merges need 100 (PD-594 (b)).
        "range.allow_merge_qps_above_split_qps=true",
        "range.merge_after_secs=2",
        "range.queue_interval_ms=500",
        "closed_ts.target_duration_ms=1000",
    ]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    let seen = Arc::new(Mutex::new(Followed::default()));
    let rt = runtime();
    let crashed = rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        drop(live);
        create_shop(&channel, &token).await;
        execute_retrying(
            &channel,
            &token,
            "CREATE COLLECTION shop.items WITH (shard_key = range(_id))",
        )
        .await;
        let gateway = cluster.channel(nodes[2].grpc).await;
        let mut watcher = tokio::spawn(follow(gateway.clone(), token.clone(), Arc::clone(&seen)));
        let mut acked: Vec<i64> = Vec::new();
        let mut attempted: Vec<i64> = Vec::new();

        // 1. A load split, then T1 (an intent in the left range) and T2 (a read) stay open.
        let writer = cluster.channel(nodes[1].grpc).await;
        let start = Instant::now();
        let mut id = 0;
        while leaseholders(&cluster, &nodes[0], &token).await.len() < 2 {
            assert!(
                start.elapsed() < PATIENCE,
                "no load split after {id} writes"
            );
            for _ in 0..20 {
                attempted.push(id);
                if insert_acknowledged(&writer, &token, id).await {
                    acked.push(id);
                }
                id += 1;
            }
        }
        let txns = TransactionServiceClient::new(gateway.clone());
        let begin = || {
            let mut txns = txns.clone();
            let token = token.clone();
            async move {
                txns.begin(authed(pb::BeginRequest::default(), &token))
                    .await
                    .unwrap_or_else(|e| panic!("begin: {e}"))
                    .into_inner()
                    .txn_id
            }
        };
        let (t1, t2, t3) = (begin().await, begin().await, begin().await);
        for (id, txn) in [(-1, &t1), (-2, &t3)] {
            DocumentServiceClient::new(gateway.clone())
                .insert(insert_into("shop", id, &token, Some(txn)))
                .await
                .unwrap_or_else(|e| panic!("insert {id} in a transaction: {e}"));
        }
        DocumentServiceClient::new(gateway.clone())
            .get(authed(
                pb::GetRequest {
                    database: "shop".into(),
                    collection: "items".into(),
                    id: Some(pb::Value {
                        rdoc_value: rdoc::encode_value(&Value::Int64(acked[0])).unwrap(),
                    }),
                    txn_id: Some(t2.clone()),
                    ..pb::GetRequest::default()
                },
                &token,
            ))
            .await
            .unwrap_or_else(|e| panic!("read in T2: {e}"));
        let beats = {
            let ids = [t1.clone(), t2.clone(), t3.clone()];
            let (txns, token) = (txns.clone(), token.clone());
            tokio::spawn(async move {
                loop {
                    for id in &ids {
                        let _ = txns
                            .clone()
                            .heartbeat(authed(pb::HeartbeatRequest { txn_id: id.clone() }, &token))
                            .await;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            })
        };

        // 2. Quiet: the ranges of the load split merge back into range 1.
        let start = Instant::now();
        for node in &nodes {
            while leaseholders(&cluster, node, &token).await.len() != 1 {
                assert!(start.elapsed() < PATIENCE, "node {} never merged", node.id);
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        let merges = sum_metric(&cluster, &nodes, &token, "rustegon_range_merges_total").await;
        assert!(merges >= 1, "{merges} merges");
        // T3's intent in the merged range is below the right range's closed timestamp: it
        // commits above the merge's write floor or is refused (retryable, the PD-582 cost).
        let t3_done = commit_outcome(&gateway, &token, &t3).await;

        // 3. (a) The merged range's leaseholder crashes and comes back.
        let holder = loop {
            if let Some(h) = holder_of(&cluster, &nodes[0], &token, 1).await {
                break h;
            }
            assert!(start.elapsed() < PATIENCE, "range 1 has no holder");
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let holder = if holder == 3 {
            move_lease(&cluster, &nodes, &token, 1, 1).await;
            1
        } else {
            holder
        };
        let i = usize::try_from(holder - 1).unwrap();
        nodes.remove(i).kill();
        nodes.insert(i, cluster.start(holder));
        let live: Vec<&Daemon> = nodes.iter().collect();
        ranges_at_least(&cluster, &live, &token, 1).await;
        drop(live);
        let t1_done = commit_outcome(&gateway, &token, &t1).await;
        let t2_wrote = DocumentServiceClient::new(gateway.clone())
            .insert(insert_into("shop", 10_000_000, &token, Some(&t2)))
            .await;
        let t2_done = match t2_wrote {
            Ok(_) => commit_outcome(&gateway, &token, &t2).await,
            Err(e) if retryable(&e) || error_detail_of(&e).is_some_and(|d| d.code == 1030) => {
                Some(false)
            }
            Err(e) => panic!("insert 10000000 in T2: {e}"),
        };
        beats.abort();
        // A transaction whose coordinator died with the leaseholder leaves its intent, which
        // holds range 1's closed timestamp (and every resolved timestamp) below it until
        // something resolves it: here a reader, which aborts the expired transaction (PD-692).
        for id in [-1, -2] {
            found_retrying(&gateway, &token, id).await;
        }
        let mut must = acked.clone();
        let mut must_not = Vec::new();
        for (id, done) in [(-1, t1_done), (-2, t3_done), (10_000_000, t2_done)] {
            attempted.push(id);
            match done {
                Some(true) => must.push(id),
                Some(false) => must_not.push(id),
                None => {}
            }
        }
        for node in &nodes {
            let id = 20_000_000 + i64::try_from(node.id).unwrap();
            attempted.push(id);
            if insert_acknowledged(&cluster.channel(node.grpc).await, &token, id).await {
                must.push(id);
            }
        }
        followed_past(&seen, &must).await;

        // 4. (b) Writes after the last checkpoint, then every node crashes and comes back.
        // The stream stops before these writes: a watcher still running while they commit could
        // checkpoint past the first ones (resolved_interval 500 ms, closed_ts 1 s; seen under
        // load), and a resume from that checkpoint rightly never delivers them again (PD-720).
        watcher.abort();
        let _ = (&mut watcher).await;
        let checkpoint = seen.lock().unwrap().resolved;
        let first = cluster.channel(nodes[0].grpc).await;
        let mut after_checkpoint = Vec::new();
        for id in 30_000_000..30_000_010 {
            attempted.push(id);
            if insert_acknowledged(&first, &token, id).await {
                after_checkpoint.push(id);
            }
        }
        for node in nodes.drain(..) {
            node.kill();
        }
        let crashed: Vec<Option<Ts>> = NODES
            .iter()
            .map(|&id| closed_of_range_1(&cluster, id))
            .collect();
        nodes.extend(NODES.iter().map(|&id| cluster.start(id)));
        let live: Vec<&Daemon> = nodes.iter().collect();
        ranges_at_least(&cluster, &live, &token, 1).await;
        drop(live);
        // Resumed from the checkpoint taken before the writes and the crash: every write
        // acknowledged after it comes, every event above it.
        seen.lock().unwrap().events.clear();
        let gateway = cluster.channel(nodes[2].grpc).await;
        let watcher = tokio::spawn(follow(gateway, token.clone(), Arc::clone(&seen)));
        for node in &nodes {
            let id = 40_000_000 + i64::try_from(node.id).unwrap();
            attempted.push(id);
            if insert_acknowledged(&cluster.channel(node.grpc).await, &token, id).await {
                after_checkpoint.push(id);
            }
        }
        followed_past(&seen, &after_checkpoint).await;
        must.extend(&after_checkpoint);
        watcher.abort();
        {
            let s = seen.lock().unwrap();
            assert!(s.broken.is_empty(), "{:?}", s.broken);
            assert!(s.resolved > checkpoint);
            for (id, at) in &s.events {
                assert!(
                    *at > checkpoint,
                    "event {id} at {at:?} below {checkpoint:?}"
                );
            }
        }

        // Every acknowledged write is there, through every node; nothing refused is; the scan
        // counts exactly what is found (no duplicate).
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            for id in &must {
                assert!(
                    found_retrying(&channel, &token, *id).await,
                    "shop/{id} through node {}",
                    node.id
                );
            }
        }
        let channel = cluster.channel(nodes[0].grpc).await;
        let mut found = 0;
        for id in &attempted {
            let there = found_retrying(&channel, &token, *id).await;
            assert!(!(there && must_not.contains(id)), "refused {id} is there");
            found += i64::from(there);
        }
        assert_eq!(count_of(&channel, &token, "items").await, found);
        let s = seen.lock().unwrap();
        eprintln!(
            "tc_shd_004 restart after merge: {} acknowledged before the merge, {merges} merges, \
             holder {holder} restarted, T1 {t1_done:?} T2 {t2_done:?} T3 {t3_done:?}, \
             {found} documents, checkpoint before the crash {checkpoint:?}, {} events after \
             it, resolved now {:?}, {} stream resets, range 1 closed after the crash {crashed:?}",
            acked.len(),
            s.events.len(),
            s.resolved,
            s.resets
        );
        drop(s);
        crashed
    });
    // The merged range's closed timestamp did not go back across the restart on any node.
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
    for (&id, before) in NODES.iter().zip(&crashed) {
        let after = closed_of_range_1(&cluster, id);
        assert!(after >= *before, "node {id}: {after:?} < {before:?}");
    }
}
/// tests build `rustegond` there for the same reason: another package's binary, which Cargo
/// does not build for this test target, and a build in the shared target directory would
/// re-uplift binaries other tests are running).
fn rustegon_cli() -> &'static std::path::Path {
    static BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        let daemon = PathBuf::from(env!("CARGO_BIN_EXE_rustegond"));
        let profile_dir = daemon.parent().unwrap().to_path_buf();
        let profile_dir_name = profile_dir.file_name().unwrap().to_owned();
        let target_dir = profile_dir.parent().unwrap().join("cli-harness");
        let profile = match profile_dir_name.to_str() {
            Some("debug") | None => "dev".to_owned(),
            Some(other) => other.to_owned(),
        };
        let status = Command::new(env!("CARGO"))
            .args([
                "build",
                "-p",
                "rustegon-cli",
                "--bin",
                "rustegon",
                "--profile",
            ])
            .arg(&profile)
            .arg("--target-dir")
            .arg(&target_dir)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .status()
            .unwrap();
        assert!(status.success(), "cargo build -p rustegon-cli failed");
        target_dir
            .join(profile_dir_name)
            .join(format!("rustegon{}", std::env::consts::EXE_SUFFIX))
    })
}

/// `rustegon import --db shop … <extra> <file>` through `node` as `admin`; its stdout.
fn cli_import(cluster: &Cluster, node: &Daemon, extra: &[&str], file: &std::path::Path) -> String {
    let mut cmd = Command::new(rustegon_cli());
    for (k, _) in std::env::vars_os() {
        let k = k.to_string_lossy().into_owned();
        if k.starts_with("RUSTEGON_") {
            cmd.env_remove(k);
        }
    }
    let output = cmd
        .args(["import", "--host", "127.0.0.1", "--port"])
        .arg(node.grpc.port().to_string())
        .arg("--ca")
        .arg(cluster.dir(1).join("certs").join("ca.crt"))
        .args(["--user", "admin", "--password-file"])
        .arg(&cluster.password_file)
        .args(["--db", "shop"])
        .args(extra)
        .arg(file)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "rustegon import {extra:?}: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

/// `(start, end)` of every range `node` lists, in key order (`end` empty: the end of the key
/// space).
async fn range_bounds(cluster: &Cluster, node: &Daemon, token: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let (status, body) = rest_json(
        cluster,
        node.http,
        token,
        "GET",
        "/api/v1/cluster/ranges",
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let unhex = |v: &serde_json::Value| -> Vec<u8> {
        let h = v.as_str().unwrap();
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    };
    let mut bounds: Vec<(Vec<u8>, Vec<u8>)> = body["ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (unhex(&r["startKey"]), unhex(&r["endKey"])))
        .collect();
    bounds.sort();
    bounds
}

/// Documents per range of the `_id`s `ids` of a collection: `counts[i]` for range `i`.
fn per_range(
    bounds: &[(Vec<u8>, Vec<u8>)],
    db_id: u32,
    coll_id: u32,
    hash: rustegon_doc::keyspace::ShardHash,
    ids: impl IntoIterator<Item = i64>,
) -> Vec<usize> {
    let mut counts = vec![0; bounds.len()];
    for id in ids {
        let key =
            rustegon_doc::keyspace::document_key(db_id, coll_id, hash, &Value::Int64(id)).unwrap();
        let i = bounds
            .iter()
            .position(|(s, e)| *s <= key && (e.is_empty() || key < *e))
            .unwrap();
        counts[i] += 1;
    }
    counts
}

/// `(db_id, coll_id)` of a split point of a user collection's document family.
fn collection_of(start: &[u8]) -> (u32, u32) {
    (
        u32::from_be_bytes(start[2..6].try_into().unwrap()),
        u32::from_be_bytes(start[6..10].try_into().unwrap()),
    )
}

/// `count(*)` of `shop.{coll}` through `channel` (a scan across every range).
async fn count_of(channel: &Channel, token: &str, coll: &str) -> i64 {
    let mut stream = QueryServiceClient::new(channel.clone())
        .execute(authed(
            pb::ExecuteRequest {
                database: "shop".into(),
                query: Some(pb::execute_request::Query::Rgql(format!(
                    "FROM shop.{coll} SELECT count(*) AS n"
                ))),
                ..pb::ExecuteRequest::default()
            },
            token,
        ))
        .await
        .unwrap()
        .into_inner();
    let mut n = None;
    while let Some(r) = stream.message().await.unwrap() {
        for d in r.batch.iter().flat_map(|b| &b.docs) {
            n = rdoc::decode(&d.rdoc).unwrap().get("n").cloned();
        }
    }
    match n {
        Some(Value::Int64(n)) => n,
        other => panic!("count of shop.{coll}: {other:?}"),
    }
}

/// TC-SHD-006 (AC-SHD-003, FR-SHD-002, FR-SHD-001; PD-575 (a), PD-600…PD-602), on three
/// `rustegond`: `rustegon import --presplit 4` of the sequential `_id`s 0…599 through a
/// gateway (the fast path is refused in cluster mode, `--fallback-bulk` loads them).
/// - **Hashed** (the default shard key, collection created by the CLI): the CLI splits at
///   `hash_bucket` 16384, 32768 and 49152, the starts of four even `hash16` bucket ranges; the
///   sequential inserts spread over the four ranges, none above twice the mean (AC-SHD-003).
/// - **Range** (`shard_key = range(_id)`, created beforehand, `--replace-empty`): the server
///   refuses `hash_bucket` (`not_hashed`) and the CLI splits at the file's `_id` quartiles
///   150, 300, 450: 150 documents in each range; further sequential inserts (600…649) all go
///   to the last range, as a range shard key orders documents by `_id`.
///
/// Every node lists the same seven ranges and counts every document through a scan.
#[test]
#[allow(clippy::too_many_lines)] // One scenario, two shard keys.
fn tc_shd_006_presplit_import_spreads_sequential_inserts_by_shard_key() {
    use rustegon_doc::keyspace::ShardHash;

    const DOCS: i64 = 600;
    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    let rt = runtime();
    let token = rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(
            &channel,
            &token,
            "CREATE COLLECTION shop.events WITH (shard_key = range(_id))",
        )
        .await;
        token
    });
    let file = cluster.root.path().join("seq.ndjson");
    std::fs::write(
        &file,
        (0..DOCS).fold(String::new(), |s, i| s + &format!("{{\"_id\": {i}}}\n")),
    )
    .unwrap();

    // Hashed: a new collection, created by the CLI.
    let out = cli_import(
        &cluster,
        &nodes[1],
        &[
            "--collection",
            "items",
            "--presplit",
            "4",
            "--fallback-bulk",
        ],
        &file,
    );
    assert!(
        out.contains("presplit shop.items\tranges=4\tat=hash buckets"),
        "{out}"
    );
    assert!(out.contains("inserted shop.items\tdocuments=600"), "{out}");
    let hashed_starts = rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        ranges_everywhere(&cluster, &live, &token, 4).await;
        let bounds = range_bounds(&cluster, &nodes[0], &token).await;
        let starts: Vec<Vec<u8>> = bounds.iter().skip(1).map(|(s, _)| s.clone()).collect();
        let (db_id, coll_id) = collection_of(&starts[0]);
        for (start, bucket) in starts.iter().zip([0x4000u16, 0x8000, 0xC000]) {
            let mut want = rustegon_doc::keyspace::family_prefix(
                db_id,
                coll_id,
                rustegon_doc::keyspace::Family::Document,
            );
            want.extend_from_slice(&bucket.to_be_bytes());
            assert_eq!(*start, want, "a hash bucket start");
        }
        let counts = per_range(&bounds, db_id, coll_id, ShardHash::Hashed, 0..DOCS);
        let mean = 600 / counts.len();
        assert!(
            counts.iter().all(|&c| c > 0 && c <= 2 * mean),
            "hashed: no range above twice the mean {mean}: {counts:?}"
        );
        eprintln!("tc_shd_006 hashed: documents per range {counts:?}");
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            assert_eq!(count_of(&channel, &token, "items").await, DOCS);
        }
        // `hash_bucket` on a range-sharded collection: refused, nothing recorded.
        let refused = execute(
            &cluster.channel(nodes[2].grpc).await,
            &token,
            "ALTER COLLECTION shop.events SPLIT AT (hash_bucket(1))",
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{refused}");
        let detail = error_detail_of(&refused).unwrap();
        assert_eq!(
            detail.details.get("reason").map(String::as_str),
            Some("not_hashed")
        );
        starts
    });

    // Range: an existing empty collection, split at the file's _id quartiles.
    let out = cli_import(
        &cluster,
        &nodes[2],
        &[
            "--collection",
            "events",
            "--replace-empty",
            "--presplit",
            "4",
            "--fallback-bulk",
        ],
        &file,
    );
    assert!(
        out.contains("presplit shop.events\tranges=4\tat=_id quantiles"),
        "{out}"
    );
    assert!(out.contains("inserted shop.events\tdocuments=600"), "{out}");
    rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        ranges_everywhere(&cluster, &live, &token, 7).await;
        let channel = cluster.channel(nodes[0].grpc).await;
        for id in DOCS..DOCS + 50 {
            let mut d = Document::new();
            d.insert("_id", Value::Int64(id));
            DocumentServiceClient::new(channel.clone())
                .insert(authed(
                    pb::InsertRequest {
                        database: "shop".into(),
                        collection: "events".into(),
                        documents: vec![pb::Document {
                            rdoc: rdoc::encode(&d).unwrap(),
                        }],
                        ..pb::InsertRequest::default()
                    },
                    &token,
                ))
                .await
                .unwrap_or_else(|e| panic!("insert events/{id}: {e}"));
        }
        let bounds = range_bounds(&cluster, &nodes[0], &token).await;
        let new: Vec<&Vec<u8>> = bounds
            .iter()
            .map(|(s, _)| s)
            .filter(|s| !s.is_empty() && !hashed_starts.contains(s))
            .collect();
        assert_eq!(new.len(), 3, "three _id split points");
        let (db_id, coll_id) = collection_of(new[0]);
        for (start, id) in new.iter().zip([150, 300, 450]) {
            let want = rustegon_doc::keyspace::document_key(
                db_id,
                coll_id,
                ShardHash::Unhashed,
                &Value::Int64(id),
            )
            .unwrap();
            assert_eq!(**start, want, "the _id quartile {id}");
        }
        let of = |ids: std::ops::Range<i64>| {
            per_range(&bounds, db_id, coll_id, ShardHash::Unhashed, ids)
        };
        let loaded: Vec<usize> = of(0..DOCS).into_iter().filter(|&c| c > 0).collect();
        assert_eq!(loaded, [150; 4], "range: the quartiles cut the load evenly");
        let tail = of(DOCS..DOCS + 50);
        let last = of(450..DOCS);
        assert_eq!(tail.iter().filter(|&&c| c > 0).count(), 1, "{tail:?}");
        assert_eq!(
            tail.iter().position(|&c| c == 50),
            last.iter().position(|&c| c == 150),
            "range: sequential inserts go to the last range: {tail:?} {last:?}"
        );
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            assert_eq!(count_of(&channel, &token, "events").await, DOCS + 50);
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// The voters of range `range` as node `node` lists them (`GET /cluster/ranges`), `None`
/// when that node holds no replica of it.
async fn voters_on(cluster: &Cluster, node: &Daemon, token: &str, range: u64) -> Option<Vec<u64>> {
    let (status, body) = rest_json(
        cluster,
        node.http,
        token,
        "GET",
        "/api/v1/cluster/ranges",
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body["ranges"].as_array().unwrap().iter().find_map(|r| {
        (r["rangeId"].as_u64() == Some(range)).then(|| {
            let mut v: Vec<u64> = r["voters"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(serde_json::Value::as_u64)
                .collect();
            v.sort_unstable();
            v
        })
    })
}

/// Waits (at most `patience`) until every node of `nodes` that lists range `range` agrees on
/// its voters and `check` accepts them; returns them.
async fn await_voters(
    cluster: &Cluster,
    nodes: &[&Daemon],
    token: &str,
    range: u64,
    patience: Duration,
    check: impl Fn(&[u64]) -> bool,
) -> Vec<u64> {
    let start = Instant::now();
    loop {
        let mut seen = Vec::new();
        for node in nodes {
            if let Some(v) = voters_on(cluster, node, token, range).await {
                seen.push((node.id, v));
            }
        }
        let members = seen.first().map(|(_, v)| v.clone()).unwrap_or_default();
        // Every member lists it the same way; a node outside it lists it no more.
        let agreed = !members.is_empty()
            && seen
                .iter()
                .all(|(id, v)| *v == members || !members.contains(id));
        if agreed
            && check(&members)
            && seen.iter().filter(|(id, _)| members.contains(id)).count()
                == nodes.iter().filter(|n| members.contains(&n.id)).count()
        {
            return members;
        }
        assert!(
            start.elapsed() < patience,
            "range {range}: voters never settled: {seen:?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Reads `db.items/{id}` through `channel`, retrying retryable refusals; panics past
/// `PATIENCE`.
async fn found_in_retrying(channel: &Channel, token: &str, db: &str, id: i64) -> bool {
    let start = Instant::now();
    loop {
        let answer = DocumentServiceClient::new(channel.clone())
            .get(authed(
                pb::GetRequest {
                    database: db.into(),
                    collection: "items".into(),
                    id: Some(pb::Value {
                        rdoc_value: rdoc::encode_value(&Value::Int64(id)).unwrap(),
                    }),
                    consistency: Some(pb::ReadConsistency {
                        level: pb::ReadConsistencyLevel::Linearizable as i32,
                        max_staleness_ms: None,
                    }),
                    ..pb::GetRequest::default()
                },
                token,
            ))
            .await;
        match answer {
            Ok(r) => return r.into_inner().document.is_some(),
            Err(e)
                if (retryable(&e) || e.code() == tonic::Code::Unavailable)
                    && start.elapsed() < PATIENCE =>
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => panic!("read of {db}/{id}: {e}"),
        }
    }
}

/// FR-SHD-003, FR-REP-002 (distributed-architecture.md §5, §2 "Dead store"; PD-670…PD-674):
/// four `rustegond`, `range.num_replicas = 3`. `ALTER COLLECTION shop2.items SPLIT AT (1)`
/// makes range 2 (on all four nodes, as its parent); its leaseholder's allocator removes one
/// replica (over-replicated), so range 2 ends on three nodes while range 1 stays on all four
/// (PD-672). Every node, the one without a replica of range 2 included (a remote-only handle
/// routed through meta1, PD-623), reads back every document of range 2 and writes new ones.
/// Then a member of range 2 is killed; once it is dead
/// (`cluster.time_until_store_dead_secs = 60`) the allocator adds the fourth node back (a
/// replica created for its leader's message, filled by a snapshot) and removes the dead one.
/// Every acknowledged document is read through every live gateway afterwards.
#[test]
#[allow(clippy::too_many_lines)]
fn fr_shd_003_four_nodes_rf3_range_moves_and_dead_node_is_replaced() {
    let cluster = Cluster::with_nodes(
        4,
        &[
            "range.num_replicas=3",
            "range.queue_interval_ms=500",
            "cluster.time_until_store_dead_secs=60",
        ],
    );
    let mut nodes: Vec<Option<Daemon>> = (1..=4).map(|id| Some(cluster.start(id))).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        for db in ["shop", "shop2"] {
            SchemaServiceClient::new(channel.clone())
                .create_database(authed(
                    CreateDatabaseRequest {
                        name: db.into(),
                        ..CreateDatabaseRequest::default()
                    },
                    &token,
                ))
                .await
                .unwrap_or_else(|e| panic!("create {db}: {e}"));
            execute_retrying(&channel, &token, &format!("CREATE COLLECTION {db}.items")).await;
        }
        execute_retrying(
            &channel,
            &token,
            "ALTER COLLECTION shop2.items SPLIT AT (1)",
        )
        .await;
        let mut written = Vec::new();
        for id in 1..=20 {
            if insert_acknowledged_with(&channel, id, || insert_into("shop2", id, &token, None))
                .await
            {
                written.push(id);
            }
        }
        // Range 2 goes down to three voters; range 1 keeps four.
        let voters = await_voters(&cluster, &live, &token, 2, PATIENCE, |v| v.len() == 3).await;
        let outside = (1..=4).find(|n| !voters.contains(n)).unwrap();
        assert_eq!(
            voters_on(&cluster, live[0], &token, 1)
                .await
                .map(|v| v.len()),
            Some(4),
            "range 1 stays on every member"
        );
        assert_eq!(
            voters_on(
                &cluster,
                live[usize::try_from(outside - 1).unwrap()],
                &token,
                2
            )
            .await,
            None,
            "node {outside} still holds range 2"
        );
        // Every gateway serves range 2, the one without a replica too (through meta1).
        for node in &live {
            let ch = cluster.channel(node.grpc).await;
            for id in &written {
                assert!(
                    found_in_retrying(&ch, &token, "shop2", *id).await,
                    "shop2/{id} on {}",
                    node.id
                );
            }
            let id = 100 + i64::try_from(node.id).unwrap();
            if insert_acknowledged_with(&ch, id, || insert_into("shop2", id, &token, None)).await {
                written.push(id);
            }
        }
        drop(live);
        // A member of range 2 dies (not the first node, whose gateway the test keeps).
        let victim = *voters.iter().rev().find(|n| **n != 1).unwrap();
        nodes[usize::try_from(victim - 1).unwrap()]
            .take()
            .unwrap()
            .kill();
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        // Dead after 9 s expiry + 60 s, then add-then-remove by the allocator.
        let replaced = await_voters(&cluster, &live, &token, 2, Duration::from_secs(240), |v| {
            v.len() == 3 && !v.contains(&victim)
        })
        .await;
        assert!(replaced.contains(&outside), "{replaced:?}");
        for node in &live {
            let ch = cluster.channel(node.grpc).await;
            for id in &written {
                assert!(
                    found_in_retrying(&ch, &token, "shop2", *id).await,
                    "shop2/{id} on {}",
                    node.id
                );
            }
        }
        let ch = cluster.channel(live[0].grpc).await;
        assert!(
            insert_acknowledged_with(&ch, 500, || insert_into("shop2", 500, &token, None)).await
        );
    });
    for node in nodes.into_iter().flatten() {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// The liveness `draining` flag and `membership` of node `node` in a `GET /cluster/members`
/// answer.
fn drain_state(members: &serde_json::Value, node: u64) -> Option<(bool, String)> {
    let member = members["members"]
        .as_array()?
        .iter()
        .find(|m| m["nodeId"].as_u64() == Some(node))?;
    let liveness = &member["liveness"];
    Some((
        liveness["draining"].as_bool()?,
        liveness["membership"].as_str()?.to_owned(),
    ))
}

/// Polls `GET /cluster/members` on `on` until `done` holds for node `node`'s drain state.
async fn await_drain_state(
    cluster: &Cluster,
    on: &Daemon,
    token: &str,
    node: u64,
    patience: Duration,
    done: impl Fn(bool, &str) -> bool,
) {
    let start = Instant::now();
    loop {
        let (status, body) = rest_json(
            cluster,
            on.http,
            token,
            "GET",
            "/api/v1/cluster/members",
            None,
        )
        .await;
        if status == 200
            && let Some((draining, membership)) = drain_state(&body, node)
            && done(draining, &membership)
        {
            return;
        }
        assert!(
            start.elapsed() < patience,
            "node {} never saw node {node} reach the state: {status} {body}",
            on.id
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// TC-OPS-007, TC-OPS-008 (FR-OPS-005, AC-OPS-005; distributed-architecture.md §2 "Drain",
/// "Decommission"; PD-701): four `rustegond`, `range.num_replicas = 3`, range 2 split off and
/// down to three voters. `POST /cluster/nodes/{id}/drain` on the holder of range 2's lease
/// (asked on another node): every node sees it draining, within 60 s it serves no lease of any
/// range, its replicas stay (range 2's voters unchanged). Then `POST
/// /cluster/nodes/{id}/decommission` of another voter of range 2 (not node 1, the test's
/// gateway): the allocator moves its replica away (range 2 keeps three voters throughout the
/// check, never fewer) and the node marks itself `decommissioned`. Every acknowledged document
/// is read through every gateway afterwards, and the decommissioned node refuses a drain and an
/// undrain. Between the two, the drained node is undrained (PD-701): ready again, no longer
/// draining on every node.
#[test]
#[allow(clippy::too_many_lines)]
fn tc_ops_007_drain_moves_leases_and_decommission_empties_the_node() {
    let cluster = Cluster::with_nodes(4, &["range.num_replicas=3", "range.queue_interval_ms=500"]);
    let nodes: Vec<Daemon> = (1..=4).map(|id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        SchemaServiceClient::new(channel.clone())
            .create_database(authed(
                CreateDatabaseRequest {
                    name: "shop2".into(),
                    ..CreateDatabaseRequest::default()
                },
                &token,
            ))
            .await
            .unwrap_or_else(|e| panic!("create shop2: {e}"));
        execute_retrying(&channel, &token, "CREATE COLLECTION shop2.items").await;
        execute_retrying(
            &channel,
            &token,
            "ALTER COLLECTION shop2.items SPLIT AT (1)",
        )
        .await;
        let mut written = Vec::new();
        for id in 1..=20 {
            if insert_acknowledged_with(&channel, id, || insert_into("shop2", id, &token, None))
                .await
            {
                written.push(id);
            }
        }
        let voters = await_voters(&cluster, &live, &token, 2, PATIENCE, |v| v.len() == 3).await;
        // Drain the holder of range 2's lease (as a member of range 2 sees it).
        let member = live[usize::try_from(voters[0] - 1).unwrap()];
        let holder = loop {
            if let Some(Some(h)) = leaseholders(&cluster, member, &token).await.get(1).copied() {
                break h;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let asked = live.iter().find(|n| n.id != holder).unwrap();
        let (status, body) = rest_json(
            &cluster,
            asked.http,
            &token,
            "POST",
            &format!("/api/v1/cluster/nodes/{holder}/drain"),
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        for node in &live {
            await_drain_state(&cluster, node, &token, holder, PATIENCE, |d, _| d).await;
        }
        let drained = live[usize::try_from(holder - 1).unwrap()];
        // Readiness turns 503 `draining` on the drained node (AC-OPS-003).
        let start = Instant::now();
        loop {
            let text = rest_raw(
                &cluster,
                drained.http,
                &token,
                "GET",
                "/api/v1/health/ready",
                None,
            )
            .await;
            if text.starts_with("HTTP/1.1 503") && text.contains("draining") {
                break;
            }
            assert!(
                start.elapsed() < PATIENCE,
                "node {holder} still ready while draining: {text}"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let start = Instant::now();
        loop {
            let held = leaseholders(&cluster, drained, &token).await;
            if held.iter().all(|h| *h != Some(holder)) {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "node {holder} still holds leases 60 s after the drain: {held:?}"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        // Replicas stay.
        assert_eq!(
            voters_on(&cluster, drained, &token, 2).await.as_deref(),
            voters.contains(&holder).then_some(voters.as_slice()),
        );
        // Undrain (PD-701), asked on another node: every node sees the drain end (after the
        // drained node's next heartbeat) and its readiness is back to 200.
        let (status, body) = rest_json(
            &cluster,
            asked.http,
            &token,
            "POST",
            &format!("/api/v1/cluster/nodes/{holder}/undrain"),
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        for node in &live {
            await_drain_state(&cluster, node, &token, holder, PATIENCE, |d, _| !d).await;
        }
        let start = Instant::now();
        loop {
            let text = rest_raw(
                &cluster,
                drained.http,
                &token,
                "GET",
                "/api/v1/health/ready",
                None,
            )
            .await;
            if text.starts_with("HTTP/1.1 200") {
                break;
            }
            assert!(
                start.elapsed() < PATIENCE,
                "node {holder} not ready again after the undrain: {text}"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        // Decommission another voter of range 2 (never node 1, the gateway kept).
        let leaving = *voters
            .iter()
            .find(|n| **n != 1 && **n != holder)
            .unwrap_or_else(|| voters.iter().find(|n| **n != 1).unwrap());
        let (status, body) = rest_json(
            &cluster,
            live[0].http,
            &token,
            "POST",
            &format!("/api/v1/cluster/nodes/{leaving}/decommission"),
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let moved = await_voters(&cluster, &live, &token, 2, Duration::from_secs(180), |v| {
            v.len() == 3 && !v.contains(&leaving)
        })
        .await;
        assert_eq!(moved.len(), 3, "{moved:?}");
        await_drain_state(
            &cluster,
            live[0],
            &token,
            leaving,
            Duration::from_secs(120),
            |_, m| m == "decommissioned",
        )
        .await;
        let (status, body) = rest_json(
            &cluster,
            live[0].http,
            &token,
            "POST",
            &format!("/api/v1/cluster/nodes/{leaving}/drain"),
            None,
        )
        .await;
        assert_eq!(
            status, 412,
            "a decommissioned node is not drained again: {body}"
        );
        let (status, body) = rest_json(
            &cluster,
            live[0].http,
            &token,
            "POST",
            &format!("/api/v1/cluster/nodes/{leaving}/undrain"),
            None,
        )
        .await;
        assert_eq!(
            status, 412,
            "a decommissioned node is not undrained: {body}"
        );
        for node in &live {
            let ch = cluster.channel(node.grpc).await;
            for id in &written {
                assert!(
                    found_in_retrying(&ch, &token, "shop2", *id).await,
                    "shop2/{id} on {}",
                    node.id
                );
            }
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// The `n` field of the single row `statement` returns through `channel`.
async fn single_count(
    channel: &Channel,
    token: &str,
    statement: &str,
) -> Result<i64, tonic::Status> {
    let mut stream = QueryServiceClient::new(channel.clone())
        .execute(authed(
            pb::ExecuteRequest {
                database: "shop".into(),
                query: Some(pb::execute_request::Query::Rgql(statement.into())),
                ..pb::ExecuteRequest::default()
            },
            token,
        ))
        .await?
        .into_inner();
    let mut n = None;
    while let Some(r) = stream.message().await? {
        for d in r.batch.iter().flat_map(|b| &b.docs) {
            n = rdoc::decode(&d.rdoc).unwrap().get("n").cloned();
        }
    }
    match n {
        Some(Value::Int64(n)) => Ok(n),
        other => panic!("{statement}: {other:?}"),
    }
}

/// M6 wave 5 groundwork (ADR-015 global secondary indexes; FR-SHD-001, PD-441): on three
/// `rustegond`, a collection with a secondary index (`n`) and a unique index (`e`) is split at
/// 1..=4 after the indexes exist, then filled; through every gateway a query on the indexed
/// field counts the right documents and a duplicate of the unique field is refused, whichever
/// range holds the document and the index entry; inserts of one unique value racing through
/// every gateway (ten rounds) never both succeed, and the index finds the winner.
#[test]
#[allow(clippy::too_many_lines)] // One scenario: fill, check every gateway, race.
fn m6_w5_secondary_and_unique_indexes_on_a_split_collection() {
    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        execute_retrying(&channel, &token, "CREATE INDEX ix_n ON shop.items (n)").await;
        execute_retrying(
            &channel,
            &token,
            "CREATE UNIQUE INDEX ux_e ON shop.items (e)",
        )
        .await;
        for at in 1..=4 {
            request_split(&channel, &token, at).await;
        }
        ranges_at_least(&cluster, &live, &token, 5).await;
        for k in 0..20 {
            execute_retrying(
                &channel,
                &token,
                &format!(
                    "INSERT INTO shop.items VALUE {{_id: {k}, n: {}, e: 'u{k}'}}",
                    k % 5
                ),
            )
            .await;
        }
        for node in &live {
            let ch = cluster.channel(node.grpc).await;
            for n in 0..5 {
                let count = single_count(
                    &ch,
                    &token,
                    &format!("FROM shop.items WHERE n = {n} SELECT count(*) AS n"),
                )
                .await
                .unwrap_or_else(|e| panic!("count n = {n} on node {}: {e}", node.id));
                assert_eq!(count, 4, "n = {n} through node {}", node.id);
            }
            let dup = execute(
                &ch,
                &token,
                &format!(
                    "INSERT INTO shop.items VALUE {{_id: {}, n: 0, e: 'u3'}}",
                    100 + node.id
                ),
            )
            .await;
            assert!(
                dup.is_err(),
                "a duplicate of a unique field accepted through node {}",
                node.id
            );
            let count = single_count(&ch, &token, "FROM shop.items SELECT count(*) AS n")
                .await
                .unwrap();
            assert_eq!(count, 20, "documents through node {}", node.id);
        }
        // The same unique value inserted at once through every gateway, under `_id`s that land
        // in different ranges: at most one insert succeeds, and the index finds exactly it.
        let mut channels = Vec::new();
        for node in &live {
            channels.push(cluster.channel(node.grpc).await);
        }
        let mut rounds_won = 0;
        for round in 0..10_i64 {
            let inserts = channels.iter().enumerate().map(|(i, ch)| {
                let (ch, token) = (ch.clone(), token.clone());
                let id = 1000 + round * 10 + i64::try_from(i).unwrap() * 3;
                tokio::spawn(async move {
                    execute(
                        &ch,
                        &token,
                        &format!("INSERT INTO shop.items VALUE {{_id: {id}, n: 9, e: 'c{round}'}}"),
                    )
                    .await
                    .is_ok()
                })
            });
            let mut won = 0;
            for task in inserts.collect::<Vec<_>>() {
                won += usize::from(task.await.unwrap());
            }
            assert!(
                won <= 1,
                "round {round}: {won} inserts of one unique value succeeded"
            );
            let found = single_count(
                &channels[0],
                &token,
                &format!("FROM shop.items WHERE e = 'c{round}' SELECT count(*) AS n"),
            )
            .await
            .unwrap();
            assert_eq!(usize::try_from(found).unwrap(), won, "round {round}");
            rounds_won += won;
        }
        eprintln!("M6 wave 5: {rounds_won} of 10 racing rounds had a winner");
        assert!(rounds_won > 0, "no racing insert ever succeeded");
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// M6 wave 5 groundwork (ADR-015; FR-SHD-001, PD-441): on three `rustegond`, a collection
/// split at 1..=4 is filled first, then indexed: the backfill covers every range, so a query on
/// the indexed field (an index scan, by `EXPLAIN`) counts every document through every
/// gateway; a unique index over a field
/// with duplicates spread over ranges is refused, one over distinct values is built.
#[test]
fn m6_w5_index_built_over_a_filled_split_collection() {
    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        for at in 1..=4 {
            request_split(&channel, &token, at).await;
        }
        ranges_at_least(&cluster, &live, &token, 5).await;
        for k in 0..40 {
            execute_retrying(
                &channel,
                &token,
                &format!(
                    "INSERT INTO shop.items VALUE {{_id: {k}, n: {}, d: {}, e: 'u{k}'}}",
                    k % 4,
                    k % 7
                ),
            )
            .await;
        }
        execute_retrying(&channel, &token, "CREATE INDEX ix_n ON shop.items (n)").await;
        let dup = execute(
            &channel,
            &token,
            "CREATE UNIQUE INDEX ux_d ON shop.items (d)",
        )
        .await;
        assert!(dup.is_err(), "a unique index over duplicates was built");
        execute_retrying(
            &channel,
            &token,
            "CREATE UNIQUE INDEX ux_e ON shop.items (e)",
        )
        .await;
        for node in &live {
            let ch = cluster.channel(node.grpc).await;
            // The counts below come through the index (a full scan would hide a partial
            // backfill).
            let plan = QueryServiceClient::new(ch.clone())
                .explain(authed(
                    pb::ExplainRequest {
                        database: "shop".into(),
                        query: Some(pb::explain_request::Query::Rgql(
                            "FROM shop.items WHERE n = 1 SELECT count(*) AS n".into(),
                        )),
                        ..pb::ExplainRequest::default()
                    },
                    &token,
                ))
                .await
                .unwrap()
                .into_inner()
                .plan_json;
            assert!(
                plan.contains("ix_n"),
                "no index scan through node {}: {plan}",
                node.id
            );
            for n in 0..4 {
                let count = single_count(
                    &ch,
                    &token,
                    &format!("FROM shop.items WHERE n = {n} SELECT count(*) AS n"),
                )
                .await
                .unwrap_or_else(|e| panic!("count n = {n} on node {}: {e}", node.id));
                assert_eq!(count, 10, "n = {n} through node {}", node.id);
            }
            let again = execute(
                &ch,
                &token,
                &format!(
                    "INSERT INTO shop.items VALUE {{_id: {}, n: 0, e: 'u7'}}",
                    200 + node.id
                ),
            )
            .await;
            assert!(
                again.is_err(),
                "the built unique index accepted a duplicate through node {}",
                node.id
            );
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// M6 wave 5 groundwork (ADR-015; FR-SHD-001, FR-TXN-004, PD-441): one unique value inserted
/// at once through every gateway of three `rustegond` (thirty rounds, `_id`s in different
/// ranges of a split collection) while node 3 is killed after round ten and restarted after
/// round twenty: no value is ever held twice, and the index agrees with the documents (the
/// count by scan equals the sum of the counts through the unique index).
#[test]
#[allow(clippy::too_many_lines)] // One scenario: fill, race, kill, restart, check.
fn m6_w5_unique_index_holds_across_a_node_kill_and_restart() {
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Option<Daemon>> = NODES.iter().map(|&id| Some(cluster.start(id))).collect();
    runtime().block_on(async {
        let token = {
            let live: Vec<&Daemon> = nodes.iter().flatten().collect();
            let (_, channel, token) = leader(&cluster, &live).await;
            create_shop(&channel, &token).await;
            execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
            execute_retrying(&channel, &token, "CREATE UNIQUE INDEX ux_e ON shop.items (e)").await;
            for at in [100, 200, 300] {
                request_split(&channel, &token, at).await;
            }
            ranges_at_least(&cluster, &live, &token, 4).await;
            token
        };
        let mut channels = Vec::new();
        for node in nodes.iter().flatten() {
            channels.push(cluster.channel(node.grpc).await);
        }
        let mut won_total = 0;
        for round in 0..30_i64 {
            if round == 10 {
                nodes[2].take().unwrap().kill();
            }
            if round == 20 {
                nodes[2] = Some(cluster.start(3));
                channels[2] = cluster.channel(nodes[2].as_ref().unwrap().grpc).await;
            }
            let inserts = channels.iter().enumerate().map(|(i, ch)| {
                let (ch, token) = (ch.clone(), token.clone());
                let id = 1 + round + 100 * i64::try_from(i).unwrap();
                tokio::spawn(async move {
                    let statement = format!("INSERT INTO shop.items VALUE {{_id: {id}, e: 'c{round}'}}");
                    let insert = execute(&ch, &token, &statement);
                    matches!(
                        tokio::time::timeout(Duration::from_secs(5), insert).await,
                        Ok(Ok(()))
                    )
                })
            });
            for task in inserts.collect::<Vec<_>>() {
                won_total += usize::from(task.await.unwrap());
            }
        }
        // Checked through node 1 once every range serves again.
        let ch = &channels[0];
        let mut by_index = 0;
        for round in 0..30_i64 {
            let statement = format!("FROM shop.items WHERE e = 'c{round}' SELECT count(*) AS n");
            let start = Instant::now();
            let n = loop {
                match single_count(ch, &token, &statement).await {
                    Ok(n) => break n,
                    Err(e) if retryable(&e) && start.elapsed() < PATIENCE => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    Err(e) => panic!("{statement}: {e}"),
                }
            };
            assert!(n <= 1, "c{round} held {n} times");
            by_index += n;
        }
        let scanned = single_count(ch, &token, "FROM shop.items SELECT count(*) AS n")
            .await
            .unwrap();
        eprintln!(
            "M6 wave 5: {won_total} acknowledged racing inserts, {by_index} through the index, {scanned} by scan"
        );
        assert_eq!(scanned, by_index, "index and documents disagree");
        assert!(
            usize::try_from(by_index).unwrap() >= won_total,
            "an acknowledged insert is missing"
        );
        assert!(won_total >= 20, "too few racing inserts succeeded: {won_total}");
    });
    for node in nodes.into_iter().flatten() {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// `ALTER COLLECTION shop.items SPLIT AT (at)`, retried on retryable refusals; a split that
/// does not apply within the statement's wait stays requested and applies later (the split
/// queue), which the callers wait for.
async fn request_split(channel: &Channel, token: &str, at: i64) {
    let statement = format!("ALTER COLLECTION shop.items SPLIT AT ({at})");
    let start = Instant::now();
    loop {
        match execute(channel, token, &statement).await {
            Ok(()) => return,
            Err(e) if e.message().contains("stay requested") => return,
            Err(e) if retryable(&e) && start.elapsed() < PATIENCE => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => panic!("{statement}: {e}"),
        }
    }
}

/// Leases per node of `nodes`, each counted on the node that names itself the range's
/// leaseholder; `None` while a range has no such node or two of them, or `ranges` ranges are
/// not all listed yet.
async fn lease_counts(
    cluster: &Cluster,
    nodes: &[&Daemon],
    token: &str,
    ranges: usize,
) -> Option<std::collections::BTreeMap<u64, usize>> {
    let mut holders: std::collections::BTreeMap<u64, Vec<u64>> = std::collections::BTreeMap::new();
    for node in nodes {
        let (status, body) = rest_json(
            cluster,
            node.http,
            token,
            "GET",
            "/api/v1/cluster/ranges",
            None,
        )
        .await;
        if status != 200 {
            return None;
        }
        for r in body["ranges"].as_array()? {
            let range = r["rangeId"].as_u64()?;
            let entry = holders.entry(range).or_default();
            if r["leaseholderId"].as_u64() == Some(node.id) {
                entry.push(node.id);
            }
        }
    }
    if holders.len() != ranges || holders.values().any(|h| h.len() != 1) {
        return None;
    }
    let mut counts: std::collections::BTreeMap<u64, usize> =
        nodes.iter().map(|n| (n.id, 0)).collect();
    for h in holders.values() {
        *counts.entry(h[0]).or_default() += 1;
    }
    Some(counts)
}

/// AC-MM-003, TC-MM-008 (FR-MM-002; lease balancing, PD-520): five `rustegond`,
/// `range.num_replicas = 3`, `shop.items` split at 1..=14 (fifteen ranges with range 1, mean
/// three leases per node): every node reaches the mean ± 20 % (three each) by lease balancing
/// alone and stays there for 10 s.
#[test]
#[ignore = "PD-746: lease balancing stops in a local optimum when not every node is a voter of every range (5 nodes, RF 3: {4,3,4,2,2} on 2026-12-09)"]
fn tc_mm_008_steady_state_lease_counts_are_within_20_percent_of_the_mean() {
    const SPLITS: i64 = 14;
    let cluster = Cluster::with_nodes(5, &["range.num_replicas=3", "range.queue_interval_ms=500"]);
    let nodes: Vec<Daemon> = (1..=5).map(|id| cluster.start(id)).collect();
    let counts = runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        for at in 1..=SPLITS {
            request_split(&channel, &token, at).await;
        }
        let ranges = usize::try_from(SPLITS).unwrap() + 1;
        let start = Instant::now();
        let mut last = None;
        loop {
            if let Some(counts) = lease_counts(&cluster, &live, &token, ranges).await {
                #[allow(clippy::cast_precision_loss)]
                let mean = ranges as f64 / live.len() as f64;
                #[allow(clippy::cast_precision_loss)]
                let within = counts
                    .values()
                    .all(|c| (*c as f64 - mean).abs() <= mean * 0.2);
                if within {
                    // Steady: it stays there (balancing moves a lease only for a node two
                    // fewer, so a balanced state does not move).
                    for _ in 0..10 {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        if let Some(again) = lease_counts(&cluster, &live, &token, ranges).await {
                            assert_eq!(again, counts, "lease counts moved at steady state");
                        }
                    }
                    break counts;
                }
                last = Some(counts);
            }
            assert!(
                start.elapsed() < Duration::from_secs(240),
                "lease counts never within 20 % of the mean: {last:?}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    eprintln!("AC-MM-003: leases per node at steady state {counts:?}");
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// Replica counts of the data ranges (every range but range 1, which stays on every member,
/// PD-672) per node of `nodes`, each range counted on the voters its own voters list; `None`
/// while the members of a range disagree.
async fn data_replica_counts(
    cluster: &Cluster,
    nodes: &[&Daemon],
    token: &str,
) -> Option<(std::collections::BTreeMap<u64, usize>, usize)> {
    let mut views: std::collections::BTreeMap<u64, Vec<(u64, Vec<u64>)>> =
        std::collections::BTreeMap::new();
    for node in nodes {
        let (status, body) = rest_json(
            cluster,
            node.http,
            token,
            "GET",
            "/api/v1/cluster/ranges",
            None,
        )
        .await;
        if status != 200 {
            return None;
        }
        for r in body["ranges"].as_array()? {
            let range = r["rangeId"].as_u64()?;
            let mut voters: Vec<u64> = r["voters"]
                .as_array()?
                .iter()
                .filter_map(serde_json::Value::as_u64)
                .collect();
            voters.sort_unstable();
            if range != 1 && voters.contains(&node.id) {
                views.entry(range).or_default().push((node.id, voters));
            }
        }
    }
    let mut counts: std::collections::BTreeMap<u64, usize> =
        nodes.iter().map(|n| (n.id, 0)).collect();
    for seen in views.values() {
        let voters = &seen[0].1;
        // Every voter lists the range, with the same voters (a stale replica disagrees).
        if seen.iter().any(|(_, v)| v != voters) || seen.len() != voters.len() {
            return None;
        }
        for v in voters {
            *counts.entry(*v).or_default() += 1;
        }
    }
    Some((counts, views.len()))
}

/// Waits (at most `patience`) until the data ranges' replica counts per node of `nodes` are
/// within ± 10 % of their mean (AC-SHD-001), `num_replicas` replicas each, every node of
/// `empty` holding none; returns the counts.
async fn await_balanced(
    cluster: &Cluster,
    nodes: &[&Daemon],
    token: &str,
    empty: &[u64],
    patience: Duration,
) -> std::collections::BTreeMap<u64, usize> {
    let start = Instant::now();
    let mut last = None;
    loop {
        if let Some((counts, ranges)) = data_replica_counts(cluster, nodes, token).await {
            let holders: Vec<usize> = counts
                .iter()
                .filter(|(id, _)| !empty.contains(id))
                .map(|(_, c)| *c)
                .collect();
            #[allow(clippy::cast_precision_loss)]
            let mean = (3 * ranges) as f64 / holders.len() as f64;
            #[allow(clippy::cast_precision_loss)]
            let within = holders
                .iter()
                .all(|c| (*c as f64 - mean).abs() <= mean * 0.1);
            let total: usize = counts.values().sum();
            if ranges > 0
                && total == 3 * ranges
                && within
                && empty
                    .iter()
                    .all(|id| counts.get(id).copied().unwrap_or(0) == 0)
            {
                return counts;
            }
            last = Some((counts, ranges));
        }
        assert!(
            start.elapsed() < patience,
            "replica counts never balanced within 10 % of the mean: {last:?}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Reads `db.items/{id}` for every id of `ids` through `channel` every 100 ms until `stop`,
/// and returns, per id, the longest time without a successful read (AC-SHD-001: no range
/// unavailable more than 5 s). A read that answers at all (found or not) counts.
async fn probe_availability(
    channel: Channel,
    token: String,
    db: &'static str,
    ids: Vec<i64>,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> Vec<(i64, Duration)> {
    let mut last_ok: Vec<Instant> = ids.iter().map(|_| Instant::now()).collect();
    let mut worst: Vec<Duration> = ids.iter().map(|_| Duration::ZERO).collect();
    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
        for (i, id) in ids.iter().enumerate() {
            let mut client = DocumentServiceClient::new(channel.clone());
            let read = client.get(authed(
                pb::GetRequest {
                    database: db.into(),
                    collection: "items".into(),
                    id: Some(pb::Value {
                        rdoc_value: rdoc::encode_value(&Value::Int64(*id)).unwrap(),
                    }),
                    consistency: Some(pb::ReadConsistency {
                        level: pb::ReadConsistencyLevel::Linearizable as i32,
                        max_staleness_ms: None,
                    }),
                    ..pb::GetRequest::default()
                },
                &token,
            ));
            let ok = matches!(
                tokio::time::timeout(Duration::from_secs(2), read).await,
                Ok(Ok(_))
            );
            let now = Instant::now();
            worst[i] = worst[i].max(now - last_ok[i]);
            if ok {
                last_ok[i] = now;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    ids.into_iter().zip(worst).collect()
}

/// TC-SHD-005, AC-SHD-001 (FR-SHD-003; distributed-architecture.md §5): five `rustegond` in
/// `cluster.peers`, `range.num_replicas = 3`; node 1 initializes the cluster and nodes 2..=4
/// join through the membership API (PD-380). `shop.items` is split at
/// 1..=10 (ten data ranges once the requested splits applied, 30 replicas: on four nodes
/// within ± 10 % of the mean 7.5; the count is read, and the wait lasts until it balances). **Adding
/// a node**: node 5 starts and joins as a voter of range 1; the allocator rebalances; node 5 holds replicas and every node is within ± 10 % of the
/// mean (6 each for 30 replicas).
/// **Removing a node**: node 2 is decommissioned; it ends with no data replica and the other
/// four balanced the same way. Throughout, one document of every data range is read through
/// node 1 every 100 ms: no range goes more than 5 s without a successful read.
#[test]
#[allow(clippy::too_many_lines)]
fn tc_shd_005_adding_and_removing_nodes_rebalances_without_unavailability() {
    const RANGES: i64 = 10;
    let cluster = Cluster::with_nodes(5, &["range.num_replicas=3", "range.queue_interval_ms=500"]);
    let start = |id: u64, bootstrap: &str| {
        let flag = format!("cluster.bootstrap={bootstrap}");
        Daemon::spawn(id, cluster.command(id, &["--set", &flag]))
    };
    // Node 1 initializes the cluster; 2..=4 join through the membership API (node 5 later).
    let mut nodes: Vec<Daemon> = vec![start(1, "init")];
    nodes.extend((2..=4).map(|id| start(id, "join")));
    // On range 1's leader: each node of `https` in turn until one accepts (RGN-3001 elsewhere).
    let add = |https: Vec<SocketAddr>, token: String, id: u64| {
        let cluster = &cluster;
        async move {
            let started = Instant::now();
            for http in https.iter().cycle() {
                let (status, body) = rest_json(
                    cluster,
                    *http,
                    &token,
                    "PUT",
                    &format!("/api/v1/cluster/members/{id}"),
                    Some(r#"{"role":"voter"}"#),
                )
                .await;
                if status == 200 {
                    return;
                }
                assert!(
                    body["error"]["retryable"] == true && started.elapsed() < PATIENCE,
                    "adding node {id}: {status} {body}"
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    };
    runtime().block_on(async {
        let (_, channel, token) = leader(&cluster, &[&nodes[0]]).await;
        for id in 2..=4 {
            add(vec![nodes[0].http], token.clone(), id).await;
        }
        let live: Vec<&Daemon> = nodes.iter().collect();
        SchemaServiceClient::new(channel.clone())
            .create_database(authed(
                CreateDatabaseRequest {
                    name: "shop".into(),
                    ..CreateDatabaseRequest::default()
                },
                &token,
            ))
            .await
            .unwrap_or_else(|e| panic!("create shop: {e}"));
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        for at in 1..=RANGES {
            request_split(&channel, &token, at).await;
        }
        let ids: Vec<i64> = (1..=RANGES).collect();
        for id in &ids {
            assert!(
                insert_acknowledged_with(&channel, *id, || insert_into("shop", *id, &token, None))
                    .await,
                "insert {id}"
            );
        }
        let before = await_balanced(&cluster, &live, &token, &[], Duration::from_secs(180)).await;
        drop(live);
        let gateway = cluster.channel(nodes[0].grpc).await;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = tokio::spawn(probe_availability(
            gateway,
            token.clone(),
            "shop",
            ids.clone(),
            Arc::clone(&stop),
        ));
        // Adding a node.
        nodes.push(start(5, "join"));
        let https: Vec<SocketAddr> = nodes.iter().map(|n| n.http).collect();
        add(https, token.clone(), 5).await;
        let live: Vec<&Daemon> = nodes.iter().collect();
        let added = await_balanced(&cluster, &live, &token, &[], Duration::from_secs(300)).await;
        assert!(added.get(&5).copied().unwrap_or(0) > 0, "{added:?}");
        // Removing a node.
        let (status, body) = rest_json(
            &cluster,
            live[0].http,
            &token,
            "POST",
            "/api/v1/cluster/nodes/2/decommission",
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let removed = await_balanced(&cluster, &live, &token, &[2], Duration::from_secs(300)).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let worst = probe.await.unwrap();
        eprintln!(
            "TC-SHD-005: replicas before {before:?}, after adding node 5 {added:?}, after \
             removing node 2 {removed:?}; longest unavailability per document {worst:?}"
        );
        for (id, gap) in &worst {
            assert!(
                *gap < Duration::from_secs(5),
                "range of shop/{id} unavailable for {gap:?}"
            );
        }
        for id in &ids {
            assert!(
                found_in_retrying(&cluster.channel(live[0].grpc).await, &token, "shop", *id).await,
                "shop/{id}"
            );
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// Real-process chaos run for M5 (docs/testing/chaos-testing.md §6, PD-430): ignored in the
/// suite, run by the owner with `RGN_CHAOS_SECS` (see the test's docs).
mod chaos {
    use std::{
        collections::{HashMap, HashSet},
        sync::atomic::{AtomicU64, Ordering},
    };

    use rustegon_sim::checker::{
        self, CheckOptions, ConsistencyModel, DEFAULT_MAX_CONFIGURATIONS, History, Op, Outcome,
        RegisterRead, Txn,
    };
    use tokio::sync::watch;

    use super::*;

    /// Registers in use at a time; every `EPOCH` the clients move to fresh ones, which keeps the
    /// WGL search per register small however long the run.
    const REGISTERS: u64 = 4;
    const EPOCH: Duration = Duration::from_secs(30);
    /// Bound of one client call; a write that runs out of it is indeterminate.
    const CALL: Duration = Duration::from_secs(3);
    /// Spare node ids for the replacements after whole-disk losses.
    const SPARES: usize = 3;
    const CLIENTS: u64 = 4;

    fn env_u64(name: &str, default: u64) -> u64 {
        std::env::var(name).map_or(default, |v| {
            v.parse()
                .unwrap_or_else(|e| panic!("{name}={v:?} is not a number: {e}"))
        })
    }

    /// xorshift64*: the nemesis schedule and the client choices, from `RGN_CHAOS_SEED`.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
        }
    }

    /// The cuttable TCP proxies between the nodes: `cut[i][j]` stops node `i + 1` reaching node
    /// `j + 1` (new connections are dropped, open ones closed).
    struct Links {
        cut: Vec<Vec<watch::Sender<bool>>>,
    }

    impl Links {
        /// Binds one proxy per ordered pair of nodes; returns the proxies and their ports.
        fn bind(peer_ports: &[u16]) -> (Self, Vec<Vec<u16>>) {
            let (mut cut, mut ports) = (Vec::new(), Vec::new());
            for _ in peer_ports {
                let (mut row_cut, mut row_ports) = (Vec::new(), Vec::new());
                for &target in peer_ports {
                    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                    row_ports.push(listener.local_addr().unwrap().port());
                    listener.set_nonblocking(true).unwrap();
                    let (tx, rx) = watch::channel(false);
                    tokio::spawn(proxy(
                        tokio::net::TcpListener::from_std(listener).unwrap(),
                        target,
                        rx,
                    ));
                    row_cut.push(tx);
                }
                cut.push(row_cut);
                ports.push(row_ports);
            }
            (Self { cut }, ports)
        }

        /// Cuts (or heals) every link to and from node `id`.
        fn isolate(&self, id: u64, cut: bool) {
            let k = usize::try_from(id - 1).unwrap();
            for (i, row) in self.cut.iter().enumerate() {
                for (j, link) in row.iter().enumerate() {
                    if i == k || j == k {
                        link.send_replace(cut);
                    }
                }
            }
        }
    }

    async fn proxy(listener: tokio::net::TcpListener, target: u16, cut: watch::Receiver<bool>) {
        loop {
            let Ok((mut inbound, _)) = listener.accept().await else {
                continue;
            };
            if *cut.borrow() {
                continue;
            }
            let mut cut = cut.clone();
            tokio::spawn(async move {
                let Ok(mut outbound) = tokio::net::TcpStream::connect(("127.0.0.1", target)).await
                else {
                    return;
                };
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                    _ = cut.wait_for(|c| *c) => {}
                }
            });
        }
    }

    /// What every client shares: the gRPC address of each running node, the session token, the
    /// recorded history and the liveness measurements.
    struct Shared {
        start: Instant,
        deadline: Instant,
        grpc: Mutex<Vec<Option<SocketAddr>>>,
        token: Mutex<String>,
        history: Mutex<Vec<Txn>>,
        next_txn: AtomicU64,
        next_value: AtomicU64,
        /// Microseconds since `start` of the last acknowledged write, and the longest gap.
        last_write: AtomicU64,
        max_gap: AtomicU64,
        /// Id of the node that acknowledged the last write (the leader, give or take a race).
        leader_hint: AtomicU64,
    }

    impl Shared {
        fn micros(&self) -> u64 {
            u64::try_from(self.start.elapsed().as_micros()).unwrap()
        }

        fn key(&self, rng: &mut Rng) -> u64 {
            let epoch = self.start.elapsed().as_secs() / EPOCH.as_secs();
            epoch * REGISTERS + rng.below(REGISTERS)
        }

        fn record(&self, outcome: Outcome, op: Op, start: u64, end: Option<u64>) {
            let id = self.next_txn.fetch_add(1, Ordering::Relaxed);
            let txn = Txn::new(id, outcome, vec![op]).with_time(start, end);
            self.history.lock().unwrap().push(txn);
        }

        fn acknowledged_write(&self, at: u64) {
            let last = self.last_write.swap(at, Ordering::Relaxed);
            self.max_gap
                .fetch_max(at.saturating_sub(last), Ordering::Relaxed);
        }
    }

    /// A channel to `addr`, or `None` when the node does not answer in time.
    async fn try_channel(cluster: &Cluster, addr: SocketAddr) -> Option<Channel> {
        let config = cluster.client_config();
        let endpoint = Endpoint::from_static("http://localhost");
        let connect = endpoint.connect_with_connector(tower::service_fn(move |_| {
            let tls = TlsConnector::from(Arc::clone(&config));
            async move {
                let conn: Box<dyn Connection> = TokioNetwork.connect(addr).await?;
                let stream = tls
                    .connect(ServerName::try_from("localhost").unwrap(), conn)
                    .await?;
                let io: Box<dyn Connection> = Box::new(stream);
                Ok::<_, std::io::Error>(TokioIo::new(io))
            }
        }));
        tokio::time::timeout(Duration::from_secs(2), connect)
            .await
            .ok()?
            .ok()
    }

    fn int(n: u64) -> Value {
        Value::Int64(i64::try_from(n).unwrap())
    }

    /// An upsert of register `key` (document `_id: key`) to `value`; `true` when acknowledged.
    async fn write_register(channel: &Channel, token: &str, key: u64, value: u64) -> bool {
        let mut d = Document::new();
        d.insert("_id", int(key));
        d.insert("v", int(value));
        let mut request = authed(
            pb::UpsertRequest {
                database: "shop".into(),
                collection: "items".into(),
                document: Some(pb::Document {
                    rdoc: rdoc::encode(&d).unwrap(),
                }),
                ..pb::UpsertRequest::default()
            },
            token,
        );
        request.set_timeout(CALL);
        let mut client = DocumentServiceClient::new(channel.clone());
        let call = client.upsert(request);
        matches!(tokio::time::timeout(CALL, call).await, Ok(Ok(_)))
    }

    /// A linearizable read of register `key`: `None` when the call failed.
    async fn read_register(channel: &Channel, token: &str, key: u64) -> Option<RegisterRead> {
        let mut request = authed(
            pb::GetRequest {
                database: "shop".into(),
                collection: "items".into(),
                id: Some(pb::Value {
                    rdoc_value: rdoc::encode_value(&int(key)).unwrap(),
                }),
                consistency: Some(pb::ReadConsistency {
                    level: pb::ReadConsistencyLevel::Linearizable as i32,
                    max_staleness_ms: None,
                }),
                ..pb::GetRequest::default()
            },
            token,
        );
        request.set_timeout(CALL);
        let mut client = DocumentServiceClient::new(channel.clone());
        let call = client.get(request);
        let response = tokio::time::timeout(CALL, call).await.ok()?.ok()?;
        Some(match response.into_inner().document {
            None => RegisterRead::Nil,
            Some(doc) => match rdoc::decode(&doc.rdoc).unwrap().get("v") {
                Some(Value::Int64(v)) => RegisterRead::Value(u64::try_from(*v).unwrap()),
                other => panic!("register {key} holds {other:?}"),
            },
        })
    }

    /// One client: single-register writes (upserts of unique values) and linearizable reads,
    /// through whichever node answers (the next one after a failure), until the deadline.
    async fn client(cluster: Arc<Cluster>, shared: Arc<Shared>, seed: u64) {
        let mut rng = Rng(seed);
        let mut channels: HashMap<SocketAddr, Channel> = HashMap::new();
        let n = cluster.ids.len();
        let mut node = usize::try_from(seed).unwrap() % n;
        while Instant::now() < shared.deadline {
            let addrs = shared.grpc.lock().unwrap().clone();
            let Some(i) = (0..n).map(|d| (node + d) % n).find(|&i| addrs[i].is_some()) else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            node = i;
            let addr = addrs[i].unwrap();
            let channel = if let Some(c) = channels.get(&addr) {
                c.clone()
            } else {
                let Some(c) = try_channel(&cluster, addr).await else {
                    node = (node + 1) % n;
                    continue;
                };
                channels.insert(addr, c.clone());
                c
            };
            let token = shared.token.lock().unwrap().clone();
            let key = shared.key(&mut rng);
            let start = shared.micros();
            let ok = if rng.below(2) == 0 {
                let value = shared.next_value.fetch_add(1, Ordering::Relaxed);
                let acknowledged = write_register(&channel, &token, key, value).await;
                let end = shared.micros();
                if acknowledged {
                    shared.record(Outcome::Ok, Op::write(key, value), start, Some(end));
                    shared.acknowledged_write(end);
                    let id = u64::try_from(node).unwrap() + 1;
                    shared.leader_hint.store(id, Ordering::Relaxed);
                } else {
                    // Any failure may still commit later (timeout, lost connection): Info is
                    // always sound; a definite refusal would only make the check stronger.
                    shared.record(Outcome::Info, Op::write(key, value), start, None);
                }
                acknowledged
            } else if let Some(read) = read_register(&channel, &token, key).await {
                let op = Op::ReadRegister { key, value: read };
                shared.record(Outcome::Ok, op, start, Some(shared.micros()));
                true
            } else {
                // A failed read observed nothing and changed nothing: not part of the history.
                false
            };
            if !ok {
                node = (node + 1) % n;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    /// A `GET /cluster/members` answer naming a leader, from the first running node with one.
    async fn leader_id(cluster: &Cluster, http: &[(u64, SocketAddr)], token: &str) -> u64 {
        let start = Instant::now();
        loop {
            for &(_, addr) in http {
                let (status, body) =
                    rest_json(cluster, addr, token, "GET", "/api/v1/cluster/members", None).await;
                if let (200, Some(leader)) = (status, body["leaderId"].as_u64()) {
                    return leader;
                }
            }
            assert!(start.elapsed() < PATIENCE, "no node knows a leader");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// One membership change (`PUT` as voter or `DELETE` of `/cluster/members/{id}`) on the
    /// leader, retried until it is accepted.
    async fn change_member(
        cluster: &Cluster,
        http: &[(u64, SocketAddr)],
        token: &str,
        method: &str,
        id: u64,
    ) {
        let start = Instant::now();
        loop {
            let leader = leader_id(cluster, http, token).await;
            if let Some(&(_, addr)) = http.iter().find(|(n, _)| *n == leader) {
                let body = (method == "PUT").then_some(r#"{"role":"voter"}"#);
                let path = format!("/api/v1/cluster/members/{id}");
                let (status, answer) = rest_json(cluster, addr, token, method, &path, body).await;
                if status == 200 {
                    return;
                }
                eprintln!("chaos: {method} member {id} on node {leader}: {status} {answer}");
            }
            assert!(
                start.elapsed() < PATIENCE,
                "{method} member {id} never accepted"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// The running daemons by node id, kept in step with `Shared::grpc`.
    struct Nodes {
        cluster: Arc<Cluster>,
        shared: Arc<Shared>,
        running: HashMap<u64, Daemon>,
    }

    impl Nodes {
        fn start(&mut self, id: u64) {
            let flag = if id == 1 {
                "cluster.bootstrap=init"
            } else {
                "cluster.bootstrap=join"
            };
            let cmd = self.cluster.command(id, &["--set", flag]);
            let daemon = tokio::task::block_in_place(|| Daemon::spawn(id, cmd));
            self.shared.grpc.lock().unwrap()[usize::try_from(id - 1).unwrap()] = Some(daemon.grpc);
            self.running.insert(id, daemon);
        }

        fn kill(&mut self, id: u64) {
            self.shared.grpc.lock().unwrap()[usize::try_from(id - 1).unwrap()] = None;
            let daemon = self.running.remove(&id).unwrap();
            tokio::task::block_in_place(|| daemon.kill());
        }

        fn ids(&self) -> Vec<u64> {
            let mut v: Vec<u64> = self.running.keys().copied().collect();
            v.sort_unstable();
            v
        }

        fn http(&self) -> Vec<(u64, SocketAddr)> {
            self.ids()
                .into_iter()
                .map(|id| (id, self.running[&id].http))
                .collect()
        }
    }

    /// M5 real-process chaos run (PD-430; TC-CHAOS-001, 002, 004 of chaos-testing.md §3 and
    /// TC-REP-001/002, AC-REP-001 on real processes). Three `rustegond` processes (an
    /// initializer and two joiners made voters through the membership API) with every peer link
    /// through a cuttable proxy; four clients write unique values to registers (one document
    /// each, upserts) and read them linearizably through any node. A seeded nemesis injects one
    /// fault at a time every `RGN_CHAOS_INTERVAL_SECS` (default 15): it kills a random node and
    /// restarts it 10 s later (TC-CHAOS-001); kills the node that acknowledged the last write
    /// (the leader); isolates a node from its peers for 20 s (TC-CHAOS-002, minority 1|2);
    /// flaps that isolation every 2 s for 10 s (TC-CHAOS-004); or destroys a node's disk: kill,
    /// removal from the group, wipe, and a spare node id joins on an empty disk and is promoted
    /// (AC-REP-001 with the PD-351 procedure; at most `SPARES` times). After `RGN_CHAOS_SECS`
    /// (default 120) every fault is healed, every register is read once more, and the history
    /// must pass WGL per register (no undecided register) and Elle at strict serializability.
    /// Liveness (the longest gap between acknowledged writes) is printed, not asserted
    /// (chaos-testing.md §2).
    #[test]
    #[ignore = "long chaos run, owner only: see docs/testing/chaos-testing.md §6"]
    #[allow(clippy::too_many_lines)] // One run: setup, nemesis, final reads, checks.
    fn tc_chaos_m5_three_rustegond_nodes_under_kills_partitions_and_disk_loss() {
        let secs = env_u64("RGN_CHAOS_SECS", 120);
        let interval = Duration::from_secs(env_u64("RGN_CHAOS_INTERVAL_SECS", 15));
        let seed = env_u64("RGN_CHAOS_SEED", 1).max(1);
        eprintln!("chaos: {secs} s, a fault every {interval:?}, seed {seed}");
        let mut cluster = Cluster::with_nodes(NODES.len() + SPARES, &[]);
        runtime().block_on(async move {
            let (links, ports) = Links::bind(&cluster.peer_ports);
            cluster.links = Some(ports);
            let cluster = Arc::new(cluster);
            let start = Instant::now();
            let shared = Arc::new(Shared {
                start,
                deadline: start + Duration::from_secs(secs),
                grpc: Mutex::new(vec![None; cluster.ids.len()]),
                token: Mutex::new(String::new()),
                history: Mutex::new(Vec::new()),
                next_txn: AtomicU64::new(1),
                next_value: AtomicU64::new(1),
                last_write: AtomicU64::new(0),
                max_gap: AtomicU64::new(0),
                leader_hint: AtomicU64::new(0),
            });
            let mut nodes = Nodes {
                cluster: Arc::clone(&cluster),
                shared: Arc::clone(&shared),
                running: HashMap::new(),
            };
            for id in NODES {
                nodes.start(id);
            }
            let (_, channel, token) = leader(&cluster, &[&nodes.running[&1]]).await;
            *shared.token.lock().unwrap() = token.clone();
            create_shop(&channel, &token).await;
            for id in [2, 3] {
                change_member(&cluster, &nodes.http(), &token, "PUT", id).await;
            }
            shared.last_write.store(shared.micros(), Ordering::Relaxed);
            let clients: Vec<_> = (0..CLIENTS)
                .map(|c| {
                    let (cluster, shared) = (Arc::clone(&cluster), Arc::clone(&shared));
                    tokio::spawn(client(cluster, shared, seed * 8 + c))
                })
                .collect();

            let mut rng = Rng(seed);
            let mut spares: Vec<u64> = (4..=u64::try_from(cluster.ids.len()).unwrap()).collect();
            let mut faults: HashMap<&str, u32> = HashMap::new();
            while Instant::now() + interval < shared.deadline {
                tokio::time::sleep(interval).await;
                let ids = nodes.ids();
                let victim = ids[usize::try_from(rng.below(ids.len() as u64)).unwrap()];
                let kind = match rng.below(if spares.is_empty() { 4 } else { 5 }) {
                    0 => "kill",
                    1 => "kill-leader",
                    2 => "partition",
                    3 => "flap",
                    _ => "disk-loss",
                };
                eprintln!(
                    "chaos: {:>6.1} s {kind}, nodes {ids:?}",
                    start.elapsed().as_secs_f64()
                );
                *faults.entry(kind).or_default() += 1;
                match kind {
                    "kill" | "kill-leader" => {
                        let hint = shared.leader_hint.load(Ordering::Relaxed);
                        let id = if kind == "kill-leader" && ids.contains(&hint) {
                            hint
                        } else {
                            victim
                        };
                        nodes.kill(id);
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        nodes.start(id);
                    }
                    "partition" => {
                        links.isolate(victim, true);
                        tokio::time::sleep(Duration::from_secs(20)).await;
                        links.isolate(victim, false);
                    }
                    "flap" => {
                        for i in 0..5 {
                            links.isolate(victim, i % 2 == 0);
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                        links.isolate(victim, false);
                    }
                    _ => {
                        let spare = spares.remove(0);
                        nodes.kill(victim);
                        let token = shared.token.lock().unwrap().clone();
                        change_member(&cluster, &nodes.http(), &token, "DELETE", victim).await;
                        std::fs::remove_dir_all(cluster.dir(victim).join("data")).unwrap();
                        nodes.start(spare);
                        change_member(&cluster, &nodes.http(), &token, "PUT", spare).await;
                        eprintln!("chaos: node {victim} replaced by node {spare}");
                    }
                }
            }
            for client in clients {
                client.await.unwrap();
            }

            // Every fault healed: read every register once more through a node that answers.
            let keys: HashSet<u64> = shared
                .history
                .lock()
                .unwrap()
                .iter()
                .flat_map(|t| &t.ops)
                .filter_map(|op| match op {
                    Op::Write { key, .. } | Op::ReadRegister { key, .. } => Some(*key),
                    _ => None,
                })
                .collect();
            let addrs: Vec<SocketAddr> = nodes.running.values().map(|d| d.grpc).collect();
            for key in keys {
                let begun = Instant::now();
                'read: loop {
                    for &addr in &addrs {
                        let token = shared.token.lock().unwrap().clone();
                        let start = shared.micros();
                        if let Some(channel) = try_channel(&cluster, addr).await
                            && let Some(read) = read_register(&channel, &token, key).await
                        {
                            let op = Op::ReadRegister { key, value: read };
                            shared.record(Outcome::Ok, op, start, Some(shared.micros()));
                            break 'read;
                        }
                    }
                    assert!(
                        begun.elapsed() < PATIENCE,
                        "register {key} unreadable after healing"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }

            let history = History::new(std::mem::take(&mut *shared.history.lock().unwrap()));
            let count = |outcome: Outcome, write: bool| {
                history
                    .txns
                    .iter()
                    .filter(|t| {
                        t.outcome == outcome && matches!(t.ops[0], Op::Write { .. }) == write
                    })
                    .count()
            };
            let (writes, unknown, reads) = (
                count(Outcome::Ok, true),
                count(Outcome::Info, true),
                count(Outcome::Ok, false),
            );
            eprintln!(
                "chaos: faults {faults:?}; acknowledged writes {writes}, indeterminate {unknown}, \
                 reads {reads}; longest gap between acknowledged writes {:.1} s",
                Duration::from_micros(shared.max_gap.load(Ordering::Relaxed)).as_secs_f64()
            );
            assert!(writes > 0 && reads > 0, "no progress");
            let wgl = checker::check_linearizability(&history, DEFAULT_MAX_CONFIGURATIONS).unwrap();
            assert!(wgl.is_valid(), "not linearizable: {:?}", wgl.violations);
            assert!(
                wgl.undecided.is_empty(),
                "WGL undecided: {:?}",
                wgl.undecided
            );
            let strict = CheckOptions::new(ConsistencyModel::StrictSerializable);
            let elle = checker::check(&history, &strict).unwrap();
            assert!(elle.is_valid(), "Elle: {:?}", elle.forbidden);
            eprintln!(
                "chaos: WGL {} operations, {} configurations; Elle clean",
                wgl.operations, wgl.configurations
            );
            for (_, daemon) in nodes.running.drain() {
                let id = daemon.id;
                let clean = tokio::task::block_in_place(|| daemon.stop());
                assert!(clean, "node {id} stopped with an error");
            }
        });
    }
}
