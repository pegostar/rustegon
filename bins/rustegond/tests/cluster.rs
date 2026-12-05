// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Process-level tests of cluster mode (M5 lane WR; replication.md §2 "Raft replica", "Peer
//! transport"; FR-REP-001, FR-CON-004, ADR-034, PD-301): three `rustegond` processes on
//! loopback with certificates of one generated CA form a Raft group; data written through the
//! leader is read through the next leader after the first one is killed, and the killed node
//! catches up when it comes back; plain text is refused; a request on a leader cut off from its
//! peers ends at its deadline with an unknown outcome instead of hanging.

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
        document_service_client::DocumentServiceClient, schema_service_client::SchemaServiceClient,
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

/// SCRAM-SHA-256 login; `None` when the node refuses it (a session is a write: only the leader
/// creates one, and only once the first administrator exists).
async fn try_login(channel: &Channel) -> Option<String> {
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
    .ok()?;
    let mut stream = AuthServiceClient::new(channel.clone())
        .authenticate(ReceiverStream::new(rx))
        .await
        .ok()?
        .into_inner();
    let Some(Step::Challenge(server_first)) = stream.message().await.ok()?.and_then(|m| m.step)
    else {
        return None;
    };
    let server_first = String::from_utf8(server_first).ok()?;
    let (fin, client_final) =
        tokio::task::spawn_blocking(move || client.server_first(&server_first).ok())
            .await
            .ok()??;
    tx.send(AuthenticateRequest {
        mechanism: 0,
        payload: client_final.into_bytes(),
        client_info: None,
    })
    .await
    .ok()?;
    let Some(Step::Success(success)) = stream.message().await.ok()?.and_then(|m| m.step) else {
        return None;
    };
    fin.server_final(std::str::from_utf8(&success.server_final).ok()?)
        .ok()?;
    Some(success.session_token)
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

/// Waits until one of `nodes` accepts a login (the leader, module docs); returns its index in
/// `nodes`, a channel to it and the session token.
async fn leader(cluster: &Cluster, nodes: &[&Daemon]) -> (usize, Channel, String) {
    let start = Instant::now();
    loop {
        for (i, node) in nodes.iter().enumerate() {
            let channel = cluster.channel(node.grpc).await;
            let login = tokio::time::timeout(Duration::from_secs(10), try_login(&channel)).await;
            if let Ok(Some(token)) = login {
                return (i, channel, token);
            }
        }
        assert!(start.elapsed() < PATIENCE, "no leader accepted a login");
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
        // The other node holds no lease: it refuses reads as well as writes (RGN-3001,
        // retryable on the leaseholder; replication.md §4) unless the lease moved to it since.
        let other = cluster.channel(live[1 - third].grpc).await;
        if try_login(&other).await.is_none() {
            let err = found(&other, &token, 1).await.unwrap_err();
            assert_eq!(error_detail_of(&err).map(|d| d.code), Some(3001), "{err:?}");
            let err = DocumentServiceClient::new(other.clone())
                .insert(insert_request(4, &token))
                .await
                .unwrap_err();
            assert_eq!(error_detail_of(&err).map(|d| d.code), Some(3001), "{err:?}");
        }
    });
    for node in nodes.into_iter().flatten() {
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
    let text = String::from_utf8_lossy(&response).into_owned();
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
