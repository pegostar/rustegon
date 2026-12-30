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
        admin_service_client::AdminServiceClient, auth_service_client::AuthServiceClient,
        authenticate_response::Step, backup_service_client::BackupServiceClient,
        change_stream_service_client::ChangeStreamServiceClient,
        document_service_client::DocumentServiceClient, dump_response,
        query_service_client::QueryServiceClient, schema_service_client::SchemaServiceClient,
        transaction_service_client::TransactionServiceClient, xdc_service_client::XdcServiceClient,
    },
};
use rustegon_security::authn::{
    scram::{ClientBinding, ScramClient},
    secret,
};
use rustegon_sim_api::{
    Connection, FileLock, FileSystem as _, Network, OsRng, StdFileSystem, SystemClock, TokioNetwork,
};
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

/// A peer port for a node, this test process's until it ends. Picked below the OS ephemeral range
/// (Windows starts it at 49152, Linux at 32768), where no other process's `bind(:0)` lands. The
/// node binds it a moment later and again at each restart: meanwhile a lock file keeps the other
/// test processes off it (two of them picked the same one in several gates, os error 10048).
fn free_port() -> u16 {
    static HELD: Mutex<Vec<FileLock>> = Mutex::new(Vec::new());
    const LOW: u32 = 20_000;
    const SPAN: u32 = 12_000;
    let locks = std::env::temp_dir().join("rustegon-test-ports");
    std::fs::create_dir_all(&locks).unwrap();
    // Processes start at different places only to try fewer taken ports.
    let start = std::process::id().wrapping_mul(7919);
    for n in 0..SPAN {
        let port = u16::try_from(LOW + start.wrapping_add(n) % SPAN).unwrap();
        // A lock of this process refuses a second one too.
        let Ok(lock) = StdFileSystem.try_lock_exclusive(&locks.join(port.to_string())) else {
            continue;
        };
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            HELD.lock().unwrap().push(lock);
            return port;
        }
    }
    panic!("no free peer port in {LOW}..{}", LOW + SPAN);
}

impl Drop for Cluster {
    /// A failed test keeps the nodes' data and JSON logs (`n<id>/data/logs`): the load-sensitive
    /// failures of the gate do not reproduce alone, so their logs are the only evidence.
    /// `RGN_KEEP_CLUSTER_FILES` keeps them after a passing run too (chaos runs measured, not
    /// asserted, such as their liveness gaps).
    fn drop(&mut self) {
        if std::thread::panicking() || std::env::var_os("RGN_KEEP_CLUSTER_FILES").is_some() {
            self.root.disable_cleanup(true);
            eprintln!("cluster files kept at {}", self.root.path().display());
        }
    }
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
        // Diagnosis: e.g. `info,rustegon_cluster=debug` logs every lease applied.
        if let Ok(level) = std::env::var("RGN_NODE_LOG_LEVEL") {
            cmd.arg("--set").arg(format!("log.level={level}"));
        }
        cmd.args(extra);
        // Linux campaigns (chaos-testing.md §6): the node's wall clock follows its file, its
        // monotonic clock does not.
        if let Some(lib) = std::env::var_os("RGN_CHAOS_FAKETIME") {
            let file = self.clock_file(id);
            if !file.exists() {
                std::fs::write(&file, "+0").unwrap();
            }
            cmd.env("LD_PRELOAD", lib)
                .env("FAKETIME_TIMESTAMP_FILE", file)
                .env("FAKETIME_DONT_FAKE_MONOTONIC", "1")
                .env("NO_FAKE_STAT", "1")
                .env("FAKETIME_CACHE_DURATION", "1");
        }
        cmd
    }

    /// The offset of node `id`'s wall clock in seconds (`+0.3`), read again every second.
    fn clock_file(&self, id: u64) -> PathBuf {
        self.dir(id).join("clock")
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
                    at: None,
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

/// PD-303 lifted (ADR-048 point 7): a logical dump over gRPC on a node of a three-node cluster
/// that is not range 1's leaseholder holds every document written before it, at the
/// snapshot's `T`; it was refused in cluster mode before.
#[test]
fn pd_303_cluster_dump_over_grpc_holds_every_document() {
    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (at, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        for id in 0..30 {
            insert(&channel, &token, id).await;
        }
        // `T` is the smallest closed timestamp, `closed_ts.target_duration_ms` (3 s) behind.
        tokio::time::sleep(Duration::from_secs(4)).await;
        let other = cluster.channel(live[(at + 1) % live.len()].grpc).await;
        let mut stream = BackupServiceClient::new(other)
            .dump(authed(pb::DumpRequest::default(), &token))
            .await
            .unwrap()
            .into_inner();
        let mut started = false;
        let mut files = std::collections::BTreeMap::<String, Vec<u8>>::default();
        while let Some(message) = stream.message().await.unwrap() {
            match message.item {
                Some(dump_response::Item::Started(_)) => started = true,
                Some(dump_response::Item::Chunk(c)) => {
                    files.entry(c.path).or_default().extend(c.data);
                }
                None => {}
            }
        }
        assert!(started);
        let data = files
            .get("shop/items.ndjson")
            .unwrap_or_else(|| panic!("files: {:?}", files.keys().collect::<Vec<_>>()));
        let lines = String::from_utf8(data.clone()).unwrap();
        assert_eq!(lines.lines().count(), 30, "{lines}");
    });
}

/// PD-761: `ListBackups`, `GetBackup` and `VerifyBackup` show `backup_id` as a full cluster
/// backup of `shop` holding the files of `manifest`.
async fn listed_as_cluster(
    client: &mut BackupServiceClient<tonic::transport::Channel>,
    token: &str,
    destination: &str,
    backup_id: &str,
    manifest: &rustegon_backup::ClusterManifest,
) {
    let listed = client
        .list_backups(authed(
            pb::ListBackupsRequest {
                destination: destination.to_owned(),
            },
            token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(listed.unreadable.is_empty(), "{listed:?}");
    let info = listed
        .backups
        .iter()
        .find(|b| b.backup_id == backup_id)
        .unwrap();
    assert_eq!(
        (info.kind.as_str(), info.chain.as_str(), info.format_version),
        ("cluster", "full", 2)
    );
    assert_eq!(info.databases, ["shop"]);
    assert_eq!(info.file_count, manifest.files.len() as u64);
    let got = client
        .get_backup(authed(
            pb::GetBackupRequest {
                destination: destination.to_owned(),
                backup_id: backup_id.to_owned(),
            },
            token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(got.files.len(), manifest.files.len());
    let verified = client
        .verify_backup(authed(
            pb::VerifyBackupRequest {
                destination: destination.to_owned(),
                backup_id: backup_id.to_owned(),
                deep: true,
            },
            token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(verified.files_checked, manifest.files.len() as u64);
    assert_eq!(verified.backup.unwrap().kind, "cluster");
}

/// Reads a backup or restore job until it ends (or two minutes pass), through retryable errors.
async fn wait_job(
    client: &mut BackupServiceClient<tonic::transport::Channel>,
    token: &str,
    job_id: &str,
) -> pb::GetBackupJobResponse {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let read = client
            .get_backup_job(authed(
                pb::GetBackupJobRequest {
                    job_id: job_id.to_owned(),
                },
                token,
            ))
            .await;
        // Range 1 changing hands (a killed node) answers with a retryable error for a while.
        let job = match read {
            Ok(r) => r.into_inner(),
            Err(e) if retryable(&e) && Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            Err(e) => panic!("job {job_id}: {e}"),
        };
        if !matches!(job.state.as_str(), "pending" | "running") || Instant::now() > deadline {
            return job;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// TC-BKP-018 (PD-757, PD-760): a cluster backup started over gRPC on a node that is not the
/// leader runs as a durable job on some node of three, ends `succeeded`, and its `.cbck` at
/// the destination deep-verifies and holds every document written before it.
#[test]
fn tc_bkp_018_cluster_backup_job_over_grpc_on_three_nodes() {
    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (at, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        for id in 0..30 {
            insert(&channel, &token, id).await;
        }
        // `T` is the smallest closed timestamp, `closed_ts.target_duration_ms` (3 s) behind.
        tokio::time::sleep(Duration::from_secs(4)).await;
        let node = live[(at + 1) % live.len()];
        // The default allowed destination of that node (PD-082).
        let dest = cluster.dir(node.id).join("data").join("backups");
        let mut client = BackupServiceClient::new(cluster.channel(node.grpc).await);
        let started = client
            .start_cluster_backup(authed(
                pb::StartClusterBackupRequest {
                    destination: dest.to_string_lossy().into_owned(),
                    databases: vec!["shop".into()],
                    ..pb::StartClusterBackupRequest::default()
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        let job = wait_job(&mut client, &token, &started.job_id).await;
        assert_eq!(job.state, "succeeded", "{job:?}");
        assert_eq!(job.backup_id, started.backup_id);
        let local =
            rustegon_backup::LocalDestination::open(Arc::new(StdFileSystem), &dest).unwrap();
        let id = rustegon_backup::BackupId::parse(&started.backup_id).unwrap();
        let manifest = rustegon_backup::cluster::verify_cluster_backup(&local, &id, true).unwrap();
        let items = manifest.databases[0]
            .collections
            .iter()
            .find(|c| c.name == "items")
            .unwrap();
        // 30 documents, plus nothing else in the span of a collection without indexes.
        assert_eq!(items.entries, 30, "{manifest:?}");
        assert!(
            rustegon_backup::Destination::exists(&local, &format!("{}.cbck", started.backup_id))
                .unwrap()
        );
        // PD-761: the backup RPCs list, describe and verify it as a cluster backup.
        let destination = dest.to_string_lossy().into_owned();
        listed_as_cluster(
            &mut client,
            &token,
            &destination,
            &started.backup_id,
            &manifest,
        )
        .await;

        // PD-758: the backup restored under another name, by a job on any node.
        let restore = client
            .start_cluster_restore(authed(
                pb::StartClusterRestoreRequest {
                    destination: dest.to_string_lossy().into_owned(),
                    backup_id: started.backup_id.clone(),
                    rename: [("shop".to_owned(), "shop_r".to_owned())].into(),
                    ..pb::StartClusterRestoreRequest::default()
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        let job = wait_job(&mut client, &token, &restore.job_id).await;
        assert_eq!(job.state, "succeeded", "{job:?}");
        assert_eq!(job.kind, "cluster_restore");
        for id in [0, 17, 29] {
            assert!(
                found_in(&channel, &token, "shop_r", id).await,
                "document {id}"
            );
        }
    });
}

/// Inserts documents `ids` of `shop.items` in one request, each with 64 bytes of padding.
async fn insert_padded(channel: &Channel, token: &str, ids: std::ops::Range<i64>) {
    let documents = ids
        .map(|id| {
            let mut d = Document::new();
            d.insert("_id", Value::Int64(id));
            d.insert("pad", Value::String("x".repeat(64)));
            pb::Document {
                rdoc: rdoc::encode(&d).unwrap(),
            }
        })
        .collect();
    DocumentServiceClient::new(channel.clone())
        .insert(authed(
            pb::InsertRequest {
                database: "shop".into(),
                collection: "items".into(),
                documents,
                ..pb::InsertRequest::default()
            },
            token,
        ))
        .await
        .unwrap();
}

/// Starts a cluster backup of `shop` to `destination` through `channel`: (job id, backup id).
async fn start_shop_backup(channel: Channel, token: &str, destination: &str) -> (String, String) {
    let started = BackupServiceClient::new(channel)
        .start_cluster_backup(authed(
            pb::StartClusterBackupRequest {
                destination: destination.to_owned(),
                databases: vec!["shop".into()],
                ..pb::StartClusterBackupRequest::default()
            },
            token,
        ))
        .await
        .unwrap()
        .into_inner();
    (started.job_id, started.backup_id)
}

/// The JSON lines node `id` has logged so far (a line still being written is skipped).
fn node_log(cluster: &Cluster, id: u64) -> Vec<serde_json::Value> {
    let Ok(entries) = std::fs::read_dir(cluster.dir(id).join("data").join("logs")) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries.map(|e| e.unwrap().path()).collect();
    files.sort();
    files
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .flat_map(|text| {
            text.lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The `job started` lines of job `job_id` in node `id`'s log.
fn job_starts(cluster: &Cluster, id: u64, job_id: &str) -> Vec<serde_json::Value> {
    node_log(cluster, id)
        .into_iter()
        .filter(|l| l["msg"] == "job started" && l["job"] == job_id)
        .collect()
}

/// TC-BKP-003 / AC-BKP-001 (DEC-045 (8), PD-758): a backup of cluster A, written to a
/// destination both clusters may use, is restored into cluster B (its own CA, data and ids)
/// after A has stopped; B then holds every document of the backup and nothing written after.
#[test]
fn tc_bkp_003_cluster_backup_restores_into_another_cluster() {
    let shared = tempfile::tempdir().unwrap();
    let dest = shared.path().display().to_string();
    let allowed = format!("backup.allowed_destinations={dest}");
    let rt = runtime();

    let a = Cluster::new(&[&allowed]);
    let a_nodes: Vec<Daemon> = NODES.iter().map(|&id| a.start(id)).collect();
    let backup_id = rt.block_on(async {
        let live: Vec<&Daemon> = a_nodes.iter().collect();
        let (_, channel, token) = leader(&a, &live).await;
        create_shop(&channel, &token).await;
        insert_padded(&channel, &token, 0..200).await;
        // The backup reads at the closed timestamp, 3 s behind (as TC-BKP-018).
        tokio::time::sleep(Duration::from_secs(4)).await;
        let (job_id, backup_id) = start_shop_backup(channel.clone(), &token, &dest).await;
        let mut client = BackupServiceClient::new(channel.clone());
        let job = wait_job(&mut client, &token, &job_id).await;
        assert_eq!(job.state, "succeeded", "{job:?}");
        // Written after the backup: never in cluster B.
        insert_padded(&channel, &token, 200..210).await;
        backup_id
    });
    drop(a_nodes);

    let b = Cluster::new(&[&allowed]);
    let b_nodes: Vec<Daemon> = NODES.iter().map(|&id| b.start(id)).collect();
    rt.block_on(async {
        let live: Vec<&Daemon> = b_nodes.iter().collect();
        let (_, channel, token) = leader(&b, &live).await;
        let mut client = BackupServiceClient::new(channel.clone());
        // Cluster B lists the backup cluster A wrote.
        let listed = client
            .list_backups(authed(
                pb::ListBackupsRequest {
                    destination: dest.clone(),
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        assert!(
            listed.backups.iter().any(|x| x.backup_id == backup_id),
            "{listed:?}"
        );
        let restore = client
            .start_cluster_restore(authed(
                pb::StartClusterRestoreRequest {
                    destination: dest.clone(),
                    backup_id: backup_id.clone(),
                    ..pb::StartClusterRestoreRequest::default()
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner();
        let job = wait_job(&mut client, &token, &restore.job_id).await;
        assert_eq!(job.state, "succeeded", "{job:?}");
        for id in [0, 1, 99, 150, 199] {
            assert!(
                found_in(&channel, &token, "shop", id).await,
                "document {id}"
            );
        }
        for id in [200, 209] {
            assert!(
                !found_in(&channel, &token, "shop", id).await,
                "document {id}"
            );
        }
    });
}

/// TC-BKP-012 (PD-755, PD-757): the node running a cluster backup job is killed while it
/// exports (parts of 2 KiB, so the export lasts seconds); after the job's lease (30 s) another
/// node adopts it from its checkpoint, logs `resumed`, and finishes it at the same T: the
/// backup holds every document written before it started and none of those written after
/// the kill.
#[test]
fn tc_bkp_012_cluster_backup_job_resumes_on_another_node_after_its_node_is_killed() {
    const DOCS: i64 = 2000;
    let shared = tempfile::tempdir().unwrap();
    let dest = shared.path().display().to_string();
    let allowed = format!("backup.allowed_destinations={dest}");
    let cluster = Cluster::new(&[&allowed, "backup.export_part_bytes=2048"]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    let rt = runtime();

    let (job_id, backup_id, runner) = rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        for start in (0..DOCS).step_by(250) {
            insert_padded(&channel, &token, start..start + 250).await;
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
        let (job_id, backup_id) = start_shop_backup(channel.clone(), &token, &dest).await;
        let mut client = BackupServiceClient::new(channel.clone());
        // Wait for the export to be under way (progress > 0: T is in the checkpoint and parts
        // are uploaded) and for the log naming the node that runs it.
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let job = client
                .get_backup_job(authed(
                    pb::GetBackupJobRequest {
                        job_id: job_id.clone(),
                    },
                    &token,
                ))
                .await
                .unwrap()
                .into_inner();
            assert!(
                matches!(job.state.as_str(), "pending" | "running"),
                "the job ended before its node could be killed: {job:?}"
            );
            let runner = NODES
                .iter()
                .copied()
                .find(|&id| !job_starts(&cluster, id, &job_id).is_empty());
            if let (Some(runner), true) = (runner, job.progress > 0) {
                return (job_id, backup_id, runner);
            }
            assert!(Instant::now() < deadline, "the job did not start: {job:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let at = nodes.iter().position(|n| n.id == runner).unwrap();
    nodes.remove(at).kill();

    rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        // After T: an adopter that took a new snapshot would include these.
        insert_padded(&channel, &token, DOCS..DOCS + 10).await;
        let mut client = BackupServiceClient::new(channel.clone());
        let job = wait_job(&mut client, &token, &job_id).await;
        assert_eq!(job.state, "succeeded", "{job:?}");
        assert_eq!(job.backup_id, backup_id);
    });
    let adopters: Vec<u64> = nodes
        .iter()
        .map(|n| n.id)
        .filter(|&id| {
            job_starts(&cluster, id, &job_id)
                .iter()
                .any(|l| l["resumed"] == true)
        })
        .collect();
    assert_eq!(adopters.len(), 1, "one surviving node resumed the job");
    let local =
        rustegon_backup::LocalDestination::open(Arc::new(StdFileSystem), shared.path()).unwrap();
    let id = rustegon_backup::BackupId::parse(&backup_id).unwrap();
    let manifest = rustegon_backup::cluster::verify_cluster_backup(&local, &id, true).unwrap();
    assert_eq!(manifest.source.node_id, format!("node{}", adopters[0]));
    let items = manifest.databases[0]
        .collections
        .iter()
        .find(|c| c.name == "items")
        .unwrap();
    assert_eq!(
        items.entries,
        u64::try_from(DOCS).unwrap(),
        "the adopter kept T: {manifest:?}"
    );
}

/// TC-BKP-011 / AC-BKP-005 in cluster mode (PD-765): every node of three ticks every second
/// on the same schedule `* * * * *`; exactly one node takes the minute (the claim is a
/// serializable transaction) and starts one `cluster_backup` job, recorded as the outcome
/// `job <id> backup <id>`, which ends `succeeded` with one `.cbck` at the shared destination.
#[test]
fn tc_bkp_011_cluster_schedule_fire_is_taken_by_one_node_and_starts_one_job() {
    let shared = tempfile::tempdir().unwrap();
    let dest = shared.path().display().to_string();
    let allowed = format!("backup.allowed_destinations={dest}");
    let cluster = Cluster::new(&["backup.schedule_tick_secs=1", &allowed]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (at, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        insert(&channel, &token, 1).await;
        // The backup reads at the closed timestamp, 3 s behind (as TC-BKP-018).
        tokio::time::sleep(Duration::from_secs(4)).await;
        let node = live[(at + 1) % live.len()];
        let mut client = BackupServiceClient::new(cluster.channel(node.grpc).await);
        client
            .create_backup_schedule(authed(
                pb::CreateBackupScheduleRequest {
                    schedule: Some(pb::BackupSchedule {
                        name: "every-minute".into(),
                        destination: dest.clone(),
                        full_cron: "* * * * *".into(),
                        retention_days: 7,
                        ..pb::BackupSchedule::default()
                    }),
                },
                &token,
            ))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(180);
        let schedule = loop {
            let listed = client
                .list_backup_schedules(authed(pb::ListBackupSchedulesRequest {}, &token))
                .await
                .unwrap()
                .into_inner();
            let s = listed.schedules.into_iter().next().unwrap();
            if s.last_outcome.starts_with("job ") {
                break s;
            }
            assert!(
                !s.last_outcome.starts_with("failed") && Instant::now() < deadline,
                "schedule did not fire: {s:?}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        // No second minute can fire while the job is followed.
        client
            .delete_backup_schedule(authed(
                pb::DeleteBackupScheduleRequest {
                    name: "every-minute".into(),
                },
                &token,
            ))
            .await
            .unwrap();
        assert_eq!(schedule.last_fire_unix_ms % 60_000, 0, "{schedule:?}");
        let words: Vec<&str> = schedule.last_outcome.split(' ').collect();
        let ["job", job_id, "backup", backup_id] = words[..] else {
            panic!("{schedule:?}");
        };
        let job = wait_job(&mut client, &token, job_id).await;
        assert_eq!(job.state, "succeeded", "{job:?}");
        assert_eq!(job.backup_id, backup_id);
        let local = rustegon_backup::LocalDestination::open(Arc::new(StdFileSystem), shared.path())
            .unwrap();
        let backups = rustegon_backup::list_any(&local).unwrap().backups;
        let ids: Vec<&str> = backups
            .iter()
            .map(rustegon_backup::AnyManifest::backup_id)
            .collect();
        assert_eq!(ids, [backup_id], "one node took the minute");
    });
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
                    at: None,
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

/// The timestamp of a causality token (`1.<wall_ns>.<logical>`, PD-768) in `metadata`.
fn causality_of(metadata: &tonic::metadata::MetadataMap) -> (u64, u32) {
    let text = metadata
        .get("rgn-causality-token")
        .expect("a data response carries a causality token")
        .to_str()
        .unwrap();
    let parts: Vec<&str> = text.split('.').collect();
    assert_eq!((parts.len(), parts[0]), (3, "1"), "{text}");
    (parts[1].parse().unwrap(), parts[2].parse().unwrap())
}

/// A `Get` of `shop.items` document `id` at `level`, with the session's causality token.
fn read_request(
    id: i64,
    token: &str,
    level: pb::ReadConsistencyLevel,
    max_staleness_ms: Option<u32>,
    session: Option<(u64, u32)>,
) -> Request<pb::GetRequest> {
    let mut request = authed(
        pb::GetRequest {
            database: "shop".into(),
            collection: "items".into(),
            id: Some(pb::Value {
                rdoc_value: rdoc::encode_value(&Value::Int64(id)).unwrap(),
            }),
            consistency: Some(pb::ReadConsistency {
                level: level as i32,
                max_staleness_ms,
                at: None,
            }),
            ..pb::GetRequest::default()
        },
        token,
    );
    with_session(&mut request, session);
    request
}

fn with_session<T>(request: &mut Request<T>, session: Option<(u64, u32)>) {
    if let Some((wall, logical)) = session {
        request.metadata_mut().insert(
            "rgn-causality-token",
            MetadataValue::try_from(format!("1.{wall}.{logical}")).unwrap(),
        );
    }
}

/// A small deterministic generator (the seed is printed, so a failure can be replayed).
fn next_random(state: &mut u64) -> usize {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    usize::try_from(*state >> 33).unwrap()
}

/// TC-CON-003 (AC-CON-005, FR-CON-005; consistency.md §2 `session`, §7 (5); PD-767, PD-768):
/// one session on three nodes sends every write and every `session` read through a gateway
/// picked at random, carrying the newest causality token it was given. Every read sees the
/// session's own write just made (read-your-writes) and an earlier one picked at random
/// (monotonic reads), and the tokens never go back (monotonic writes: each write commits above
/// the token it carried).
#[test]
fn tc_con_003_session_through_random_gateways_keeps_the_session_guarantees() {
    const OPS: i64 = 60;
    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    let mut state = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            % 1_000_000_007,
    )
    .unwrap();
    eprintln!("TC-CON-003 seed {state}");
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        let mut gateways = Vec::new();
        for node in &nodes {
            gateways.push(cluster.channel(node.grpc).await);
        }
        let mut session = None;
        let advance = |session: &mut Option<(u64, u32)>, seen: (u64, u32)| {
            assert!(
                Some(seen) >= *session,
                "token went back: {seen:?} < {session:?}"
            );
            *session = Some(seen);
        };
        for id in 0..OPS {
            let gateway = &gateways[next_random(&mut state) % gateways.len()];
            let mut write = insert_request(id, &token);
            with_session(&mut write, session);
            let written = DocumentServiceClient::new(gateway.clone())
                .insert(write)
                .await
                .unwrap();
            advance(&mut session, causality_of(written.metadata()));
            let earlier = i64::try_from(next_random(&mut state)).unwrap() % (id + 1);
            for wanted in [id, earlier] {
                let gateway = &gateways[next_random(&mut state) % gateways.len()];
                let read = DocumentServiceClient::new(gateway.clone())
                    .get(read_request(
                        wanted,
                        &token,
                        pb::ReadConsistencyLevel::Session,
                        None,
                        session,
                    ))
                    .await
                    .unwrap();
                advance(&mut session, causality_of(read.metadata()));
                assert!(
                    read.get_ref().document.is_some(),
                    "session read of {wanted} after writing {id} missed it"
                );
            }
        }
    });
}

/// TC-CON-002 (AC-CON-001, FR-CON-001; consistency.md §2, §7 (4); PD-767): on three nodes a
/// `follower` read through each gateway sees a write once the closed timestamps passed it, and
/// a `bounded_staleness(Δ)` read returns a state no older than its arrival − Δ −
/// `max_clock_offset` (its causality token names the read timestamp). Then two nodes are killed: the
/// survivor, without a quorum, still serves `follower` reads from its own replica (available
/// while any replica is up), refuses `linearizable` ones, and answers a bound it cannot meet
/// with `RGN-3007`.
#[test]
#[allow(clippy::too_many_lines)] // One scenario: bounds with a quorum, then without one.
fn tc_con_002_staleness_bounds_and_follower_reads_without_a_quorum() {
    const BOUND_MS: u32 = 5_000;
    let offset = Duration::from_millis(500);
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Option<Daemon>> = NODES.iter().map(|&id| Some(cluster.start(id))).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        insert(&channel, &token, 1).await;
        let mut gateways = Vec::new();
        for node in &live {
            gateways.push(cluster.channel(node.grpc).await);
        }
        drop(live);
        let wall_ns = || {
            u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
            )
            .unwrap()
        };
        // The closed timestamps pass the write on every node (target 3 s, published every
        // 200 ms): every gateway's follower read then sees it.
        let start = Instant::now();
        for gateway in &gateways {
            loop {
                let read = DocumentServiceClient::new(gateway.clone())
                    .get(read_request(
                        1,
                        &token,
                        pb::ReadConsistencyLevel::Follower,
                        None,
                        None,
                    ))
                    .await;
                // Below the database's creation the catalog has no `shop` yet: not yet.
                if read.is_ok_and(|r| r.get_ref().document.is_some()) {
                    break;
                }
                assert!(
                    start.elapsed() < PATIENCE,
                    "follower reads never saw the write"
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        // Once the closed timestamps passed it, a bounded read through each gateway.
        for gateway in &gateways {
            let arrival = wall_ns();
            let read = DocumentServiceClient::new(gateway.clone())
                .get(read_request(
                    1,
                    &token,
                    pb::ReadConsistencyLevel::BoundedStaleness,
                    Some(BOUND_MS),
                    None,
                ))
                .await
                .unwrap();
            let (read_at, _) = causality_of(read.metadata());
            let floor = arrival
                - u64::from(BOUND_MS) * 1_000_000
                - u64::try_from(offset.as_nanos()).unwrap();
            assert!(read_at >= floor, "read at {read_at}, older than {floor}");
        }
        // Two nodes die: the last one has no quorum, no lease, no leaseholder to ask.
        nodes[0].take().unwrap().kill();
        nodes[1].take().unwrap().kill();
        let survivor = gateways.pop().unwrap();
        let follower = DocumentServiceClient::new(survivor.clone())
            .get(read_request(
                1,
                &token,
                pb::ReadConsistencyLevel::Follower,
                None,
                None,
            ))
            .await
            .unwrap();
        assert!(follower.get_ref().document.is_some());
        let err = DocumentServiceClient::new(survivor.clone())
            .get(read_request(
                1,
                &token,
                pb::ReadConsistencyLevel::Linearizable,
                None,
                None,
            ))
            .await
            .expect_err("no linearizable read without a leaseholder");
        assert!(retryable(&err), "{err:?}");
        // A 1 ms bound is beyond the survivor's closed timestamp, which stopped advancing.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let err = DocumentServiceClient::new(survivor)
            .get(read_request(
                1,
                &token,
                pb::ReadConsistencyLevel::BoundedStaleness,
                Some(1),
                None,
            ))
            .await
            .expect_err("no replica fresh enough");
        let detail = error_detail_of(&err).expect("an error detail");
        assert_eq!(detail.code, 3007, "{err:?}");
    });
}

/// TC-CON-005 (AC-CON-002, FR-CON-002; PD-769): the write concern `all` on three nodes. With
/// every voter up an insert with `ALL` is acknowledged at once. With a follower down the insert
/// still commits on the other two, but waits the 5 s bound and answers `RGN-3006` with
/// `committed = true`, not retryable, and the document is there; the same holds for the commit
/// of an explicit transaction begun with `ALL`. A `MAJORITY` insert does not wait.
#[test]
fn tc_con_005_write_concern_all_waits_for_every_voter_then_reports_committed() {
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Option<Daemon>> = NODES.iter().map(|&id| Some(cluster.start(id))).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (at, channel, token) = leader(&cluster, &live).await;
        drop(live);
        create_shop(&channel, &token).await;
        let with = |id: i64, concern: pb::WriteConcern| {
            let mut request = insert_request(id, &token);
            request.get_mut().options = Some(pb::WriteOptions {
                write_concern: concern as i32,
            });
            request
        };
        let started = Instant::now();
        DocumentServiceClient::new(channel.clone())
            .insert(with(1, pb::WriteConcern::All))
            .await
            .expect("every voter is up");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );

        let follower = (0..nodes.len()).find(|&i| i != at).unwrap();
        nodes[follower].take().unwrap().kill();
        let started = Instant::now();
        DocumentServiceClient::new(channel.clone())
            .insert(with(2, pb::WriteConcern::Majority))
            .await
            .expect("a majority is up");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "{:?}",
            started.elapsed()
        );

        let check = |err: &tonic::Status, waited: Duration| {
            let detail = error_detail_of(err).expect("an error detail");
            assert_eq!(detail.code, 3006, "{err:?}");
            assert_eq!(detail.committed, Some(true), "{err:?}");
            assert!(!detail.retryable, "{err:?}");
            assert!(waited >= Duration::from_millis(4900), "{waited:?}");
        };
        let started = Instant::now();
        let err = DocumentServiceClient::new(channel.clone())
            .insert(with(3, pb::WriteConcern::All))
            .await
            .expect_err("a voter is down");
        check(&err, started.elapsed());
        assert!(
            found(&channel, &token, 3).await.unwrap(),
            "committed all the same"
        );

        let mut txns = TransactionServiceClient::new(channel.clone());
        let txn = txns
            .begin(authed(
                pb::BeginRequest {
                    write_concern: pb::WriteConcern::All as i32,
                    ..pb::BeginRequest::default()
                },
                &token,
            ))
            .await
            .unwrap()
            .into_inner()
            .txn_id;
        let mut request = insert_request(4, &token);
        request.get_mut().txn_id = Some(txn.clone());
        DocumentServiceClient::new(channel.clone())
            .insert(request)
            .await
            .unwrap();
        let started = Instant::now();
        let err = txns
            .commit(authed(pb::CommitRequest { txn_id: txn }, &token))
            .await
            .expect_err("a voter is down");
        check(&err, started.elapsed());
        assert!(
            found(&channel, &token, 4).await.unwrap(),
            "committed all the same"
        );
    });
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
/// that does not hold the lease is refused with RGN-3002 `not_run` naming the holder, one to a node that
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
            assert_eq!(refused["error"]["code"], 3002, "{status} {refused}");
            assert_eq!(refused["error"]["details"]["reason"], "not_run");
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

/// PD-828 (FR-MM-001, FR-REP-004): writes sent to the survivors all through a failover, each
/// with time to spare and never repeated, are not refused because nobody serves the range yet.
/// Two refusals did that: of a gateway whose leaseholder is dead, and of the new leader while
/// the dead node's lease runs out. Only a call that was already with the dead node may fail
/// (`forward_lost`: it may have been applied, so nobody but the client can repeat it).
#[test]
fn pd_828_no_call_is_refused_while_a_failover_runs() {
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Option<Daemon>> = NODES.iter().map(|&id| Some(cluster.start(id))).collect();
    let refused = runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (first, channel, token) = leader(&cluster, &live).await;
        let leader_id = live[first].id;
        create_shop(&channel, &token).await;
        insert(&channel, &token, 1).await;
        leader_known(&cluster, &live, &token, leader_id).await;
        let mut survivors = Vec::new();
        for node in live.iter().filter(|n| n.id != leader_id) {
            survivors.push(cluster.channel(node.grpc).await);
        }
        drop(live);
        nodes[usize::try_from(leader_id - 1).unwrap()]
            .take()
            .unwrap()
            .kill();
        let killed = Instant::now();
        let mut calls = tokio::task::JoinSet::new();
        let mut id = 1;
        while killed.elapsed() < Duration::from_secs(5) {
            for survivor in &survivors {
                id += 1;
                let mut request = insert_request(id, &token);
                request.set_timeout(Duration::from_secs(20));
                let mut client = DocumentServiceClient::new(survivor.clone());
                let sent = killed.elapsed();
                calls.spawn(
                    async move { (sent, client.insert(request).await.err(), killed.elapsed()) },
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut refused = Vec::new();
        let mut slowest = Duration::ZERO;
        while let Some(call) = calls.join_next().await {
            let (sent, failed, ended) = call.unwrap();
            slowest = slowest.max(ended.saturating_sub(sent));
            let Some(status) = failed else {
                continue;
            };
            let lost = error_detail_of(&status)
                .is_some_and(|d| d.details.get("reason").is_some_and(|r| r == "forward_lost"));
            if !lost {
                refused.push((sent, status.message().to_owned()));
            }
        }
        eprintln!("PD-828: the slowest of {id} calls took {slowest:?}");
        refused.sort();
        refused
    });
    assert!(
        refused.is_empty(),
        "{} calls refused during the failover: {refused:#?}",
        refused.len()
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
        move_lease(&cluster, &nodes, &token, 2, VICTIM).await;
        move_lease(&cluster, &nodes, &token, 1, 1).await;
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
/// below 1 s: with schema leases (ADR-046, PD-683) the writes read no descriptor from range 1
/// (61–148 ms measured; with the cache off, the negative control, 2.4 s, as before the fix).
#[test]
fn fr_rep_004_range_1_failover_keeps_a_live_nodes_epoch_lease_serving() {
    const LIMIT: Duration = Duration::from_secs(1);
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
        move_lease(&cluster, &nodes, &token, 2, 2).await;
        move_lease(&cluster, &nodes, &token, 1, 1).await;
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
/// but refuses changes (RGN-3002 `not_run`); the leader refuses to remove itself. Once the initializer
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
        assert_eq!(body["error"]["code"], 3002, "{status} {body}");
        assert_eq!(body["error"]["details"]["reason"], "not_run");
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
    // The listing reads meta1 through range 1: while its lease moves it answers a retryable
    // RGN-3001 (503), which a client retries.
    let mut attempts = 0;
    let body = loop {
        let (status, body) = rest_json(
            cluster,
            node.http,
            token,
            "GET",
            "/api/v1/cluster/ranges",
            None,
        )
        .await;
        attempts += 1;
        if status == 503 && body["error"]["retryable"] == true && attempts < 20 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        }
        assert_eq!(status, 200, "{body}");
        break body;
    };
    body["ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["leaseholderId"].as_u64())
        .collect()
}

/// Moves range `range`'s lease to node `target` with the transfer API on its holder and waits
/// until every node names `target`.
///
/// The lease balancer runs too (every second, `rustegond` `spawn_lease_balancer`): a node
/// holding two leases more than another hands one over, the lowest range id first. So callers
/// pinning range 1 and range 2 move range 2 first (afterwards no node holds two, and the
/// balancer leaves the 1/1/0 layout alone), and a lease the balancer moves while the nodes are
/// still catching up is moved again here.
async fn move_lease(cluster: &Cluster, nodes: &[Daemon], token: &str, range: u64, target: u64) {
    // How long the nodes get to name the new holder before the move is checked again.
    const AGREE: Duration = Duration::from_secs(5);
    let index = usize::try_from(range - 1).unwrap();
    let start = Instant::now();
    'moved: loop {
        transfer_lease(cluster, nodes, token, range, target, start).await;
        let round = Instant::now();
        for node in nodes {
            loop {
                let seen = leaseholders(cluster, node, token).await;
                if seen[index] == Some(target) {
                    break;
                }
                assert!(
                    start.elapsed() < PATIENCE,
                    "node {} disagrees on range {range} (target {target}): leaseholders {seen:?}",
                    node.id
                );
                if round.elapsed() > AGREE {
                    continue 'moved;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        return;
    }
}

/// The transfer half of [`move_lease`]: until node 1 names `target` as range `range`'s holder.
async fn transfer_lease(
    cluster: &Cluster,
    nodes: &[Daemon],
    token: &str,
    range: u64,
    target: u64,
    start: Instant,
) {
    let index = usize::try_from(range - 1).unwrap();
    loop {
        assert!(
            start.elapsed() < PATIENCE,
            "range {range} never moved to {target}"
        );
        let holder = leaseholders(cluster, &nodes[0], token).await[index];
        if holder == Some(target) {
            return;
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
            // The target is catching up, or the lease moved meanwhile.
            assert_eq!(answer["error"]["code"], 3002, "{status} {answer}");
            tokio::time::sleep(Duration::from_millis(200)).await;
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

/// Whether `db.items` document `id` is visible through `channel` (a linearizable read),
/// retrying retryable errors (a lease on the move).
async fn found_in(channel: &Channel, token: &str, db: &str, id: i64) -> bool {
    let start = Instant::now();
    loop {
        match try_found_in(channel, token, db, id).await {
            Ok(found) => return found,
            Err(e) if retryable(&e) && start.elapsed() < PATIENCE => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => panic!("read of {db}/{id}: {e}"),
        }
    }
}

/// Whether `db.items` holds document `id`, read linearizably through `channel`.
async fn try_found_in(
    channel: &Channel,
    token: &str,
    db: &str,
    id: i64,
) -> Result<bool, tonic::Status> {
    Ok(DocumentServiceClient::new(channel.clone())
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
                    at: None,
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
        move_lease(&cluster, &nodes, &token, 2, 2).await;
        move_lease(&cluster, &nodes, &token, 1, 1).await;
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

/// The `_id`s a page of `FROM shop.items ORDER BY n` returns and its continuation token.
async fn page(
    channel: &Channel,
    token: &str,
    resume: Option<Vec<u8>>,
) -> Result<(Vec<i64>, Option<Vec<u8>>), tonic::Status> {
    let request = pb::ExecuteRequest {
        database: "shop".into(),
        query: Some(pb::execute_request::Query::Rgql(
            "FROM shop.items ORDER BY n".into(),
        )),
        options: Some(pb::ExecOptions {
            batch_size: Some(2),
            max_batches: Some(1),
            continuation_token: resume,
            ..pb::ExecOptions::default()
        }),
        ..pb::ExecuteRequest::default()
    };
    let mut stream = QueryServiceClient::new(channel.clone())
        .execute(authed(request, token))
        .await?
        .into_inner();
    let (mut ids, mut next) = (Vec::new(), None);
    while let Some(response) = stream.message().await? {
        let batch = response.batch.unwrap();
        for d in &batch.docs {
            match rdoc::decode(&d.rdoc).unwrap().get("_id") {
                Some(Value::Int64(id)) => ids.push(*id),
                other => panic!("_id: {other:?}"),
            }
        }
        next = batch.continuation_token.or(next);
    }
    Ok((ids, next))
}

/// TC-QL-007, AC-QL-007 (FR-QL-007): a continuation token opens on every node with no file
/// copied between them, and paging goes on from where it was, without gaps or duplicates, when
/// the node that issued the token is gone.
#[test]
fn tc_ql_007_continuation_tokens_open_on_every_node() {
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        let rows: Vec<String> = (1..=8).map(|i| format!("{{_id: {i}, n: {i}}}")).collect();
        let insert = format!("INSERT INTO shop.items VALUES {}", rows.join(", "));
        execute_retrying(&channel, &token, &insert).await;
        // On a split store each node runs the queries sent to it.
        execute_retrying(&channel, &token, "ALTER COLLECTION shop.items SPLIT AT (5)").await;
        ranges_everywhere(&cluster, &live, &token, 2).await;
        drop(live);

        let mut seen = Vec::new();
        let mut resume = None;
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            let (ids, next) = page(&channel, &token, resume).await.unwrap();
            seen.extend(ids);
            resume = next;
        }
        assert_eq!(seen, [1, 2, 3, 4, 5, 6]);
        // The last token came from node 3.
        nodes.pop().unwrap().kill();
        let channel = cluster.channel(nodes[0].grpc).await;
        let start = Instant::now();
        let (ids, _) = loop {
            match page(&channel, &token, resume.clone()).await {
                Ok(page) => break page,
                Err(e) if retryable(&e) && start.elapsed() < PATIENCE => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(e) => panic!("{e}"),
            }
        };
        assert_eq!(ids, [7, 8]);
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// FR-IDX-004, AC-IDX-004 on three nodes: `ANALYZE` on one node is seen from every other, and
/// the use of an index adds up what each node served; a node that is down is named.
#[test]
fn tc_idx_007_index_stats_add_up_over_the_nodes() {
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        for statement in [
            "CREATE COLLECTION shop.items",
            "INSERT INTO shop.items VALUES {_id: 1, n: 1}, {_id: 2, n: 2}, {_id: 3, n: 2}",
            "CREATE INDEX by_n ON shop.items (n)",
        ] {
            execute_retrying(&channel, &token, statement).await;
        }
        // On a split store each node runs, and counts, the queries sent to it.
        execute_retrying(&channel, &token, "ALTER COLLECTION shop.items SPLIT AT (2)").await;
        ranges_everywhere(&cluster, &live, &token, 2).await;
        drop(live);
        let ports: Vec<_> = nodes.iter().map(|n| n.grpc).collect();
        let stats = |node: usize| {
            let (cluster, grpc, token) = (&cluster, ports[node], token.clone());
            async move {
                let request = pb::IndexStatsRequest {
                    database: "shop".into(),
                    collection: "items".into(),
                };
                let mut schema = SchemaServiceClient::new(cluster.channel(grpc).await);
                let request = authed(request, &token);
                schema.index_stats(request).await.unwrap().into_inner()
            }
        };
        // The build runs in the background: `ANALYZE` again until it measured all of it.
        let start = Instant::now();
        loop {
            let first = cluster.channel(nodes[0].grpc).await;
            execute_retrying(&first, &token, "ANALYZE shop.items").await;
            if stats(1).await.indexes[0].entries == Some(3) {
                break;
            }
            assert!(start.elapsed() < PATIENCE, "{:?}", stats(1).await);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for node in &nodes {
            let channel = cluster.channel(node.grpc).await;
            execute_retrying(&channel, &token, "FROM shop.items WHERE n = 2").await;
        }
        for node in 0..nodes.len() {
            let seen = stats(node).await;
            assert!(seen.measured_unix_ms.is_some(), "{seen:?}");
            assert!(seen.unreachable_nodes.is_empty(), "{seen:?}");
            let by_n = &seen.indexes[0];
            assert!(by_n.lookups + by_n.scans >= 3, "{seen:?}");
            assert!(by_n.entries_read >= 6, "{seen:?}");
        }
        let all = stats(1).await.indexes[0].lookups;
        nodes.pop().unwrap().kill();
        let without = stats(1).await;
        assert_eq!(without.unreachable_nodes, [3]);
        // Node 3 had a part of the use.
        assert!(without.indexes[0].lookups < all, "{all}: {without:?}");
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// The rows of `statement`, as documents.
async fn rows(channel: &Channel, token: &str, statement: &str) -> Vec<Document> {
    try_rows(channel, token, statement).await.unwrap()
}

async fn try_rows(
    channel: &Channel,
    token: &str,
    statement: &str,
) -> Result<Vec<Document>, tonic::Status> {
    let request = pb::ExecuteRequest {
        database: "shop".into(),
        query: Some(pb::execute_request::Query::Rgql(statement.into())),
        ..pb::ExecuteRequest::default()
    };
    let mut stream = QueryServiceClient::new(channel.clone())
        .execute(authed(request, token))
        .await?
        .into_inner();
    let mut out = Vec::new();
    while let Some(response) = stream.message().await? {
        let batch = response.batch.unwrap();
        out.extend(batch.docs.iter().map(|d| rdoc::decode(&d.rdoc).unwrap()));
    }
    Ok(out)
}

/// FR-QL-008, DEC-065 on a split store: a query that waits for a lock on node 1 is listed and
/// stopped through node 2, within a second; `SHOW RANGES` lists the ranges of a collection.
#[test]
fn tc_ql_008_a_query_of_another_node_is_killed() {
    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        for statement in [
            "CREATE COLLECTION shop.items",
            "INSERT INTO shop.items VALUES {_id: 1, n: 1}, {_id: 9, n: 9}",
            "ALTER COLLECTION shop.items SPLIT AT (5)",
        ] {
            execute_retrying(&channel, &token, statement).await;
        }
        ranges_everywhere(&cluster, &live, &token, 2).await;
        let first = cluster.channel(nodes[0].grpc).await;
        let second = cluster.channel(nodes[1].grpc).await;
        let ranges = rows(&second, &token, "SHOW RANGES FROM COLLECTION shop.items").await;
        assert_eq!(ranges.len(), 2, "{ranges:?}");
        assert_eq!(ranges[0].get("end_key"), ranges[1].get("start_key"));
        // AC-OPS-001: every range has one leader, and the writes above were proposed by one.
        let sample = |name: &'static str| sum_metric(&cluster, &nodes, &token, name);
        assert_eq!(sample("rustegon_raft_leader_ranges").await, 2);
        assert!(sample("rustegon_raft_proposals_total").await > 0);

        let mut txns = TransactionServiceClient::new(first.clone());
        let begun = txns
            .begin(authed(pb::BeginRequest::default(), &token))
            .await
            .unwrap();
        let update = |txn_id: Option<String>| {
            let request = pb::ExecuteRequest {
                database: "shop".into(),
                query: Some(pb::execute_request::Query::Rgql(
                    "UPDATE items SET n = 2 WHERE _id = 1".into(),
                )),
                txn_id,
                ..pb::ExecuteRequest::default()
            };
            let (channel, request) = (first.clone(), authed(request, &token));
            async move {
                let mut stream = QueryServiceClient::new(channel)
                    .execute(request)
                    .await?
                    .into_inner();
                while stream.message().await?.is_some() {}
                Ok::<(), tonic::Status>(())
            }
        };
        update(Some(begun.into_inner().txn_id)).await.unwrap();
        let blocked = tokio::spawn(update(None));
        let start = Instant::now();
        let id = loop {
            let listed = rows(&second, &token, "SHOW QUERIES").await;
            if let Some(row) = listed.first() {
                assert_eq!(row.get("node"), Some(&Value::Int64(1)), "{row:?}");
                match row.get("query_id") {
                    Some(Value::String(id)) => break id.clone(),
                    other => panic!("query_id: {other:?}"),
                }
            }
            assert!(start.elapsed() < PATIENCE);
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let at = Instant::now();
        execute(&second, &token, &format!("KILL QUERY '{id}'"))
            .await
            .unwrap();
        let stopped = blocked.await.unwrap().unwrap_err();
        assert!(at.elapsed() < Duration::from_secs(1), "{:?}", at.elapsed());
        assert_eq!(error_detail_of(&stopped).unwrap().code, 5005, "{stopped}");
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// NFR-OBS-001: the trace id a client sends is in the log of every node that works for its
/// call; so is the one the gateway makes when the client sends none.
#[test]
fn nfr_obs_001_one_trace_id_on_every_node_of_a_call() {
    const SENT: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let cluster = Cluster::new(&["log.level=info,rustegon_server=debug"]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        let split = "ALTER COLLECTION shop.items SPLIT AT (100)";
        execute_retrying(&channel, &token, split).await;
        ranges_everywhere(&cluster, &live, &token, 2).await;
        // Each range on a node of its own: no gateway serves a scan of both alone.
        move_lease(&cluster, &nodes, &token, 2, 2).await;
        move_lease(&cluster, &nodes, &token, 1, 1).await;
        for traceparent in [Some(format!("00-{SENT}-00f067aa0ba902b7-01")), None] {
            let request = || {
                let mut request = authed(
                    pb::ExecuteRequest {
                        database: "shop".into(),
                        query: Some(pb::execute_request::Query::Rgql("FROM items".into())),
                        ..pb::ExecuteRequest::default()
                    },
                    &token,
                );
                if let Some(t) = &traceparent {
                    let t = t.parse().unwrap();
                    request.metadata_mut().insert("traceparent", t);
                }
                request
            };
            let mut query = QueryServiceClient::new(cluster.channel(nodes[2].grpc).await);
            until_ok("the scan through node 3", async || {
                let mut rows = query.execute(request()).await?.into_inner();
                while rows.message().await?.is_some() {}
                Ok(())
            })
            .await;
        }
        // What node 3 asked nodes 1 and 2, by trace.
        let served = |node: u64| -> std::collections::BTreeSet<String> {
            let lines = node_log(&cluster, node).into_iter();
            lines
                .filter(|l| l["msg"] == "range request of another node")
                .filter_map(|l| l["trace_id"].as_str().map(ToOwned::to_owned))
                .collect()
        };
        // The log is written in the background.
        let end = Instant::now() + PATIENCE;
        loop {
            let both: Vec<String> = served(1).intersection(&served(2)).cloned().collect();
            if both.iter().any(|t| t == SENT) && both.iter().any(|t| t != SENT) {
                break;
            }
            assert!(Instant::now() < end, "traces on both nodes: {both:?}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    for node in nodes.drain(..) {
        assert!(node.stop());
    }
}

/// Repeats `call` until it succeeds; only a retryable refusal is tried again.
async fn until_ok(what: &str, mut call: impl AsyncFnMut() -> Result<(), tonic::Status>) {
    let end = Instant::now() + PATIENCE;
    while let Err(e) = call().await {
        assert!(retryable(&e) && Instant::now() < end, "{what}: {e:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// FR-TXN-010, AC-TXN-009 on a split store, whose transactions live on the node each client
/// reached: any node lists them all with the node that holds each, and kills one held by
/// another; its lock is free, and a statement on a third node waiting for one stops, within a
/// second. A node that is down is named, and an id nobody else holds is then `RGN-3002`.
#[test]
#[allow(clippy::too_many_lines)]
fn tc_txn_015_transactions_of_every_node_are_listed_and_killed_from_any() {
    const WITHIN: Duration = Duration::from_secs(1);
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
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
        drop(live);
        let mut txns = Vec::new();
        for node in &nodes {
            txns.push(TransactionServiceClient::new(
                cluster.channel(node.grpc).await,
            ));
        }
        let begin = |node: usize, label: &str| {
            let (mut txns, token, label) = (txns[node].clone(), token.clone(), label.to_owned());
            async move {
                let request = pb::BeginRequest {
                    label: Some(label),
                    ..pb::BeginRequest::default()
                };
                let begun = txns.begin(authed(request, &token)).await.unwrap();
                begun.into_inner().txn_id
            }
        };
        let list = |node: usize| {
            let (mut txns, token) = (txns[node].clone(), token.clone());
            async move {
                let request = authed(pb::ListRequest {}, &token);
                txns.list(request).await.unwrap().into_inner()
            }
        };
        let kill = |node: usize, txn_id: &str| {
            let (mut txns, token, txn_id) = (txns[node].clone(), token.clone(), txn_id.to_owned());
            async move {
                let request = authed(pb::KillRequest { txn_id }, &token);
                txns.kill(request).await.map(|r| r.into_inner().killed)
            }
        };
        let insert_via = |node: usize, txn: Option<String>| {
            let (cluster, grpc) = (&cluster, nodes[node].grpc);
            let request = insert_into("shop", 1, &token, txn.as_deref());
            async move {
                let mut docs = DocumentServiceClient::new(cluster.channel(grpc).await);
                docs.insert(request).await
            }
        };

        // Node 1 holds the lock of document 1; a transaction of node 3 waits for it.
        let holder = begin(0, "holder").await;
        insert_via(0, Some(holder.clone())).await.unwrap();
        let waiter = begin(2, "waiter").await;
        let mut docs = DocumentServiceClient::new(cluster.channel(nodes[2].grpc).await);
        let request = insert_into("shop", 1, &token, Some(&waiter));
        let blocked = tokio::spawn(async move { docs.insert(request).await });
        let start = Instant::now();
        let listed = loop {
            let listed = list(1).await;
            if listed.transactions.iter().any(|t| t.waiting_on.is_some()) {
                break listed;
            }
            assert!(start.elapsed() < PATIENCE, "{listed:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert!(listed.unreachable_nodes.is_empty(), "{listed:?}");
        let seen: Vec<_> = listed
            .transactions
            .iter()
            .map(|t| (t.label.as_deref(), t.node_id, t.waiting_on.clone()))
            .collect();
        assert_eq!(
            seen,
            [
                (Some("holder"), 1, None),
                (Some("waiter"), 3, Some(holder.clone()))
            ]
        );
        assert!(listed.transactions[0].keys_written >= 1);

        // Both killed through node 2, which holds neither.
        let at = Instant::now();
        assert!(kill(1, &waiter).await.unwrap());
        let stopped = blocked.await.unwrap().unwrap_err();
        assert!(at.elapsed() < WITHIN, "{:?}: {stopped}", at.elapsed());
        let detail = error_detail_of(&stopped).unwrap();
        assert_eq!(detail.details["reason"], "killed", "{stopped}");
        let at = Instant::now();
        assert!(kill(1, &holder).await.unwrap());
        insert_via(2, None).await.unwrap();
        assert!(at.elapsed() < WITHIN, "{:?}", at.elapsed());
        assert_eq!(list(1).await.transactions, []);
        let unknown = "00000000-0000-4000-8000-000000000000";
        let refused = kill(1, unknown).await.unwrap_err();
        assert_eq!(error_detail_of(&refused).unwrap().code, 1030, "{refused}");

        nodes.pop().unwrap().kill();
        assert_eq!(list(1).await.unreachable_nodes, [3]);
        let refused = kill(1, unknown).await.unwrap_err();
        let detail = error_detail_of(&refused).unwrap();
        assert!(detail.code == 3002 && detail.retryable, "{refused}");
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
        move_lease(&cluster, &nodes, &token, 2, 2).await;
        move_lease(&cluster, &nodes, &token, 1, 1).await;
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
    found_retrying_also(channel, token, id, tonic::Code::Unavailable).await
}

/// [`found_retrying`] that also retries `also`.
async fn found_retrying_also(channel: &Channel, token: &str, id: i64, also: tonic::Code) -> bool {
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
                        at: None,
                    }),
                    ..pb::GetRequest::default()
                },
                token,
            ))
            .await;
        match answer {
            Ok(r) => return r.into_inner().document.is_some(),
            Err(e)
                if (retryable(&e) || e.code() == tonic::Code::Unavailable || e.code() == also)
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

/// PD-823 (FR-SHD-001): three `rustegond` that split by load; clients read ranges of a
/// secondary index through every node while the store splits and its leases move. No answer
/// may carry a node-internal code (`RGN-3001`, protocol.md §7, DEC-076): when the routing gives
/// up after its bounded attempts the client gets a retryable `RGN-3002`.
#[test]
fn pd_823_no_internal_code_reaches_a_client_while_ranges_split_by_load() {
    const DOCS: i64 = 400;
    let cluster = Cluster::new(&[
        "range.auto_split=true",
        "range.split_qps=5",
        "range.split_qps_secs=2",
        "range.auto_merge=false",
    ]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        for from in (0..DOCS).step_by(50) {
            let rows: Vec<String> = (from..from + 50)
                .map(|i| format!("{{_id: {i}, n: {i}}}"))
                .collect();
            let insert = format!("INSERT INTO shop.items VALUES {}", rows.join(", "));
            execute_retrying(&channel, &token, &insert).await;
        }
        execute_retrying(&channel, &token, "CREATE INDEX by_n ON shop.items (n)").await;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut readers = tokio::task::JoinSet::new();
        for (r, node) in nodes.iter().enumerate() {
            let (channel, token) = (cluster.channel(node.grpc).await, token.clone());
            let stop = Arc::clone(&stop);
            readers.spawn(async move {
                let mut from = i64::try_from(r).unwrap() * 100;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let query = format!("FROM shop.items WHERE n >= {from} AND n < {}", from + 20);
                    if let Err(e) = execute(&channel, &token, &query).await {
                        let internal = error_detail_of(&e)
                            .and_then(|d| u16::try_from(d.code).ok())
                            .and_then(rustegon_common::ErrorCode::from_code)
                            .is_some_and(rustegon_common::ErrorCode::is_internal);
                        assert!(!internal, "{query}: {e}");
                        assert!(
                            retryable(&e) || e.code() == tonic::Code::Unavailable,
                            "{query}: {e}"
                        );
                    }
                    from = (from + 20) % (DOCS - 20);
                }
            });
        }
        // Several splits, and some time after them for the leases to settle.
        let start = Instant::now();
        while leaseholders(&cluster, &nodes[0], &token).await.len() < 4 {
            assert!(
                start.elapsed() < PATIENCE,
                "the store did not split by load"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        while let Some(reader) = readers.join_next().await {
            reader.unwrap();
        }
    });
    let hidden: usize = NODES
        .iter()
        .map(|&id| {
            node_log(&cluster, id)
                .iter()
                .filter(|l| l["msg"] == "internal error code answered to a client as RGN-3002")
                .count()
        })
        .sum();
    eprintln!("PD-823: {hidden} internal codes answered as RGN-3002");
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

/// TC-CHAOS-013 (NFR-REL-003, AC-REL-003, ADR-052): three `rustegond`; a bit flips in the
/// largest SST of the leaseholder, which keeps running. Every acknowledged document stays
/// readable through every gateway, the damaged node meets the block (a read or a compaction),
/// leaves service, rebuilds itself from the new leader and holds complete data again.
#[test]
fn tc_chaos_013_bit_flip_in_an_sst_is_detected_and_the_replica_rebuilt() {
    let cluster = Cluster::new(&["range.auto_split=false", "storage.memtable_size=1048576"]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (at, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        let mut acked = Vec::new();
        for id in 0..500 {
            if insert_acknowledged_with(&channel, id, || padded_insert(id, &token, 8 << 10)).await {
                acked.push(id);
            }
        }
        assert!(acked.len() > 400, "{} acknowledged", acked.len());

        // The largest SST on the leaseholder's disk, damaged in place under the running node.
        let damage = || {
            let mut ssts = Vec::new();
            let mut dirs = vec![cluster.root.path().join(format!("n{}", nodes[at].id))];
            while let Some(dir) = dirs.pop() {
                for entry in std::fs::read_dir(dir).unwrap().map(Result::unwrap) {
                    let path = entry.path();
                    if path.is_dir() {
                        dirs.push(path);
                    } else if path.extension().is_some_and(|e| e == "sst") {
                        ssts.push((entry.metadata().unwrap().len(), path));
                    }
                }
            }
            let (len, path) = ssts.into_iter().max().expect("no SST flushed");
            flip_bit(&path, len / 2);
            path
        };
        let mut damaged = damage();

        for node in &nodes {
            let gateway = cluster.channel(node.grpc).await;
            for id in &acked {
                assert!(
                    // The read that meets the block says so (RGN-5002); the replica then leaves
                    // service and another one answers.
                    found_retrying_also(&gateway, &token, *id, tonic::Code::DataLoss).await,
                    "shop/{id} through node {}",
                    node.id
                );
            }
        }
        let victim = std::slice::from_ref(&nodes[at]);
        let start = Instant::now();
        loop {
            let found = sum_metric(
                &cluster,
                victim,
                &token,
                "rustegon_storage_corrupt_blocks_total",
            )
            .await;
            let out = sum_metric(&cluster, victim, &token, "rustegon_ranges_quarantined").await;
            if found >= 1 && out == 0 {
                break;
            }
            assert!(
                start.elapsed() < PATIENCE,
                "{found} corrupt blocks met, {out} ranges still out of service"
            );
            if found == 0 && !damaged.exists() {
                // A compaction that had read the file before the damage replaced it.
                damaged = damage();
                for id in &acked {
                    let also = tonic::Code::DataLoss;
                    assert!(found_retrying_also(&channel, &token, *id, also).await);
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// Flips one bit of the byte at `offset` of `path`, in place.
fn flip_bit(path: &std::path::Path, offset: u64) {
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut byte = [0u8];
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.read_exact(&mut byte).unwrap();
    byte[0] ^= 0x04;
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();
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
/// (`range.merge_after_secs = 2`, `range.merge_qps = 400`). `ALTER COLLECTION shop.items SPLIT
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
        // reads of the split points), about 50 requests per second at this queue interval
        // (measured 2026-12-25; each kind of node record adds some 6): cold below 200.
        "range.merge_qps=400",
        // A split_qps of 5 sits below range 1's own system load; merges need 400 (PD-594 (b)).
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
        "range.merge_qps=200",
        // A split_qps of 5 sits below range 1's own system load (PD-594 (b)). A range is cold
        // below half of merge_qps: range 1 carries 35–80 requests/s here (system load, the
        // open transactions' heartbeats, this test's polling), so at 100 it was cold for the
        // 2 s a merge needs only by chance and the right range chased its lease for minutes
        // (measured 2026-12-16); 200 keeps it cold.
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
        // Until the gateway applied the split it forwards `Begin` to range 1's leaseholder; a
        // statement after it runs here and answers the retryable `coordinator_lost` (PD-555):
        // the client begins again.
        let (t1, t2, t3) = 'begun: loop {
            let (t1, t2, t3) = (begin().await, begin().await, begin().await);
            for (id, txn) in [(-1, &t1), (-2, &t3)] {
                if let Err(e) = DocumentServiceClient::new(gateway.clone())
                    .insert(insert_into("shop", id, &token, Some(txn)))
                    .await
                {
                    assert!(
                        retryable(&e) && start.elapsed() < PATIENCE,
                        "insert {id} in a transaction: {e}"
                    );
                    for txn in [&t1, &t2, &t3] {
                        // Best effort: one that is gone expires by itself.
                        let request = pb::RollbackRequest {
                            txn_id: txn.clone(),
                        };
                        let _ = txns.clone().rollback(authed(request, &token)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue 'begun;
                }
            }
            break (t1, t2, t3);
        };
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
                        at: None,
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

/// NFR-REL-004, ADR-054 point 3: of three `rustegond`, one is below `storage.min_free_space`.
/// It hands every lease over and stays ready, no write is refused, whichever node takes it, and
/// its replicas follow.
#[test]
fn nfr_rel_004_a_node_short_of_space_hands_its_leases_over() {
    let cluster = Cluster::new(&[]);
    // Twice what is free now: below the limit, far above a quarter of it. Node 1 starts first,
    // so it is likely to hold the first lease.
    let id = 1;
    let space = StdFileSystem.volume_space(cluster.root.path()).unwrap();
    let limit = space.unwrap().free * 2;
    let set = format!("storage.min_free_space={limit}");
    let mut nodes = vec![Daemon::spawn(id, cluster.command(id, &["--set", &set]))];
    nodes.extend(NODES[1..].iter().map(|&id| cluster.start(id)));
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, _, token) = leader(&cluster, &live).await;
        let (short, other) = (live[0], live[1]);
        // Until then a DDL forwarded to node 1 is refused.
        let start = Instant::now();
        while leaseholders(&cluster, other, &token).await != [Some(2)]
            && leaseholders(&cluster, other, &token).await != [Some(3)]
        {
            assert!(start.elapsed() < PATIENCE, "node 1 kept its lease");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        // DDL goes to a node with space; six ranges, so that balancing would use every node.
        split_shop(&cluster.channel(other.grpc).await, &token, 5).await;
        let gateway = cluster.channel(short.grpc).await;
        // Long enough for the balancer to have given it the lease back.
        let start = Instant::now();
        let mut held_last = Duration::ZERO;
        let mut next = 1;
        while start.elapsed() < Duration::from_secs(20) {
            if leaseholders(&cluster, other, &token)
                .await
                .contains(&Some(id))
            {
                held_last = start.elapsed();
            }
            assert!(insert_acknowledged(&gateway, &token, next).await);
            next += 1;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(
            held_last < Duration::from_secs(12),
            "node {id} still held a lease after {held_last:?}"
        );
        for written in 1..next {
            assert!(found_retrying(&gateway, &token, written).await, "{written}");
        }
        let path = "/api/v1/health/ready";
        let ready = rest_raw(&cluster, short.http, &token, "GET", path, None).await;
        assert!(ready.starts_with("HTTP/1.1 200"), "{ready}");
    });
    for node in nodes {
        assert!(node.stop(), "a node stopped with an error");
    }
}

/// The file that slows the Raft log syncs of node `id` down (`slow_io.rs`, debug builds only).
#[cfg(debug_assertions)]
fn slow_sync_switch(cluster: &Cluster, id: u64) -> PathBuf {
    cluster.dir(id).join("slow-sync")
}

/// Three nodes whose log syncs can be slowed down ([`slow_sync_switch`]).
#[cfg(debug_assertions)]
fn start_with_slow_sync_switches(cluster: &Cluster) -> Vec<Daemon> {
    NODES
        .iter()
        .map(|&id| {
            let mut command = cluster.command(id, &[]);
            command.env("RGN_TEST_SLOW_SYNC", slow_sync_switch(cluster, id));
            Daemon::spawn(id, command)
        })
        .collect()
}

/// Waits, at most `patience`, until `node` says on `/metrics` whether its disk is slow as
/// `slow` says.
async fn await_slow_disk(
    cluster: &Cluster,
    node: &Daemon,
    token: &str,
    slow: bool,
    patience: Duration,
) {
    let start = Instant::now();
    let sample = format!("rustegon_node_slow_disk {}", u8::from(slow));
    loop {
        let text = rest_raw(cluster, node.http, token, "GET", "/metrics", None).await;
        if text.lines().any(|l| l == sample) {
            return;
        }
        assert!(start.elapsed() < patience, "node {}: no {sample}", node.id);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// TC-CHAOS-009, ADR-055 point 3: the log of one of three `rustegond` becomes slow. It hands
/// every lease over, gets none back, stays ready, and no write is lost.
#[cfg(debug_assertions)]
#[test]
fn tc_chaos_009_a_node_with_a_slow_log_hands_its_leases_over() {
    let cluster = Cluster::new(&[]);
    let nodes = start_with_slow_sync_switches(&cluster);
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        split_shop(&channel, &token, 5).await;
        let (slow, other) = (live[0], live[1]);
        let holds = async || {
            leaseholders(&cluster, other, &token)
                .await
                .contains(&Some(slow.id))
        };
        // Balancing gives every node leases: there is something to hand over.
        let start = Instant::now();
        while !holds().await {
            assert!(start.elapsed() < PATIENCE, "node 1 never held a lease");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        std::fs::write(slow_sync_switch(&cluster, slow.id), "150").unwrap();
        await_slow_disk(&cluster, slow, &token, true, PATIENCE).await;
        // The transfers are under way. The others learn that it is slow from its record, which
        // it takes a while to write: one of them may give a lease back meanwhile. From then on it
        // holds none.
        let start = Instant::now();
        let gateway = cluster.channel(slow.grpc).await;
        let mut held_last = Duration::ZERO;
        let mut next = 1000;
        while start.elapsed() < Duration::from_secs(75) {
            if holds().await {
                held_last = start.elapsed();
            }
            assert!(insert_acknowledged(&gateway, &token, next).await);
            next += 1;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(
            held_last < Duration::from_secs(45),
            "node 1 still held a lease after {held_last:?}"
        );
        for written in 1000..next {
            assert!(found_retrying(&gateway, &token, written).await, "{written}");
        }
        let path = "/api/v1/health/ready";
        let ready = rest_raw(&cluster, slow.http, &token, "GET", path, None).await;
        assert!(ready.starts_with("HTTP/1.1 200"), "{ready}");
    });
    for node in nodes {
        assert!(node.stop(), "a node stopped with an error");
    }
}

/// PD-829 (FR-REP-002, FR-REP-004): more calls than three `rustegond` with slow logs can serve,
/// on a store of several ranges, so that every node is full of its clients' calls and of the
/// other nodes'. All of them wait on blocking threads, where the Raft ticks and the liveness
/// heartbeats run too: no healthy node may be taken for dead, and once the load ends the
/// cluster serves.
#[cfg(debug_assertions)]
#[test]
fn pd_829_an_overload_does_not_stop_the_raft_ticks_and_the_heartbeats() {
    const CALLS_PER_NODE: i64 = 500;
    let cluster = Cluster::new(&[]);
    let nodes = start_with_slow_sync_switches(&cluster);
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        split_shop(&channel, &token, 5).await;
        // Balancing spreads the leases: from then on every node needs the others.
        let start = Instant::now();
        loop {
            let holders = leaseholders(&cluster, live[0], &token).await;
            if NODES.iter().all(|&id| holders.contains(&Some(id))) {
                break;
            }
            assert!(start.elapsed() < PATIENCE, "leases not spread: {holders:?}");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        for id in NODES {
            std::fs::write(slow_sync_switch(&cluster, id), "100").unwrap();
        }
        let mut calls = tokio::task::JoinSet::new();
        for (node, first) in live.iter().zip((1000..).step_by(10_000)) {
            // A connection takes 256 calls at a time at most: more of them fill a node.
            for part in 0..5 {
                let channel = cluster.channel(node.grpc).await;
                for id in 0..CALLS_PER_NODE / 5 {
                    let id = first + part * CALLS_PER_NODE + id;
                    let mut client = DocumentServiceClient::new(channel.clone());
                    let mut request = insert_request(id, &token);
                    request.set_timeout(Duration::from_secs(30));
                    calls.spawn(async move { client.insert(request).await.is_ok() });
                }
            }
        }
        let mut served = 0;
        while let Some(ok) = calls.join_next().await {
            served += u32::from(ok.unwrap());
        }
        eprintln!("PD-829: {served} calls served in the overload");
        // Threads that wait in a circle serve next to nothing (0 to 11 in five runs of six, 125 to
        // 143 without the circle); the false deaths below do not come in every run.
        assert!(
            served >= 40,
            "only {served} calls served: the nodes wait for each other"
        );
        for id in NODES {
            std::fs::remove_file(slow_sync_switch(&cluster, id)).unwrap();
        }
        assert!(insert_acknowledged(&channel, &token, 999).await);
    });
    let taken_for_dead: Vec<(u64, usize)> = NODES
        .iter()
        .map(|&id| {
            let lost =
                |l: &&serde_json::Value| l["msg"] == "liveness: this node's epoch was incremented";
            (id, node_log(&cluster, id).iter().filter(lost).count())
        })
        .collect();
    assert!(
        taken_for_dead.iter().all(|(_, n)| *n == 0),
        "nodes taken for dead (node, times): {taken_for_dead:?}"
    );
    for node in nodes {
        assert!(node.stop(), "a node stopped with an error");
    }
}

/// TC-CHAOS-009, ADR-055 point 3: with every log slow there is nobody better, so no lease
/// moves and the cluster goes on.
#[cfg(debug_assertions)]
#[test]
fn tc_chaos_009_no_lease_moves_when_every_log_is_slow() {
    let cluster = Cluster::new(&[]);
    let nodes = start_with_slow_sync_switches(&cluster);
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        split_shop(&channel, &token, 5).await;
        for node in &live {
            std::fs::write(slow_sync_switch(&cluster, node.id), "150").unwrap();
        }
        for node in &live {
            await_slow_disk(&cluster, node, &token, true, PATIENCE).await;
        }
        // A slow node needs up to half a minute to write its record and the others read the
        // records every 5 s: until then one may still hand it a lease (ADR-055 note 6).
        tokio::time::sleep(Duration::from_secs(40)).await;
        let start = Instant::now();
        let before = loop {
            let holders = leaseholders(&cluster, live[0], &token).await;
            if holders.iter().all(Option::is_some) {
                break holders;
            }
            assert!(start.elapsed() < PATIENCE, "{holders:?}");
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        let start = Instant::now();
        let mut next = 1000;
        while start.elapsed() < Duration::from_secs(20) {
            assert!(insert_acknowledged(&channel, &token, next).await);
            next += 1;
            // With every log slow a lease may lapse for a moment under load (seen in the Linux
            // gate, 2 runs of 6 beside each other); it must not show up on another node.
            let now = leaseholders(&cluster, live[0], &token).await;
            let moved =
                |(now, before): (&Option<u64>, &Option<u64>)| now.is_some() && now != before;
            assert!(!now.iter().zip(&before).any(moved), "{now:?}, {before:?}");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let start = Instant::now();
        while leaseholders(&cluster, live[0], &token).await != before {
            assert!(start.elapsed() < PATIENCE, "a lease did not come back");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    for node in nodes {
        assert!(node.stop(), "a node stopped with an error");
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
    let mut nodes: Vec<Daemon> = (1..=4).map(|id| cluster.start(id)).collect();
    let (token, leaving) = runtime().block_on(async {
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
        (token, leaving)
    });
    // ADR-047: the decommissioned node fenced its schema lease cache before it wrote its
    // record, so once it is stopped a schema change no longer waits the 10 s lease out for it.
    let at = nodes.iter().position(|n| n.id == leaving).unwrap();
    nodes.remove(at).kill();
    let took = runtime().block_on(async {
        let ch = cluster.channel(nodes[0].grpc).await;
        let start = Instant::now();
        execute_retrying(&ch, &token, "CREATE COLLECTION shop2.more").await;
        start.elapsed()
    });
    eprintln!("ADR-047: schema change with the decommissioned node stopped took {took:?}");
    assert!(
        took < Duration::from_secs(9),
        "the drain waited for the decommissioned node: {took:?}"
    );
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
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

/// Writers that go on while the test restarts nodes: each inserts documents of its own ids,
/// `{_id, f0: _id % 11, f1: _id % 12, …}`, through whatever node answers, and deletes every
/// fifth again.
struct Writers {
    stop: Arc<std::sync::atomic::AtomicBool>,
    tasks: Vec<tokio::task::JoinHandle<(Vec<i64>, Vec<i64>)>>,
}

/// The fields of the documents of [`Writers`], each for an index of its own.
const WRITER_FIELDS: i64 = 6;

impl Writers {
    fn start(cluster: &Arc<Cluster>, grpc: &Arc<Mutex<Vec<SocketAddr>>>, token: &str) -> Self {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let tasks = (0..4)
            .map(|w| {
                let (cluster, grpc, stop) =
                    (Arc::clone(cluster), Arc::clone(grpc), Arc::clone(&stop));
                let token = token.to_owned();
                tokio::spawn(async move {
                    let (mut present, mut unknown) = (Vec::new(), Vec::new());
                    let mut id = 1_000_000 * (w + 1);
                    let mut turn = usize::try_from(w).unwrap();
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let address = {
                            let grpc = grpc.lock().unwrap();
                            grpc[turn % grpc.len()]
                        };
                        turn += 1;
                        let Some(channel) = try_channel(&cluster, address).await else {
                            continue;
                        };
                        // A connection serves until its node goes.
                        loop {
                            id += 1;
                            let fields: String = (0..WRITER_FIELDS)
                                .map(|f| format!(", f{f}: {}", id % (11 + f)))
                                .collect::<Vec<_>>()
                                .concat();
                            let insert =
                                format!("INSERT INTO shop.items VALUE {{_id: {id}{fields}}}");
                            let delete = format!("DELETE FROM shop.items WHERE _id = {id}");
                            let mut done = execute(&channel, &token, &insert).await;
                            if done.is_ok() && id % 5 == 0 {
                                done = execute(&channel, &token, &delete).await;
                            } else if done.is_ok() {
                                present.push(id);
                            }
                            if done.is_err() {
                                unknown.push(id);
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                break;
                            }
                            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                                break;
                            }
                        }
                    }
                    (present, unknown)
                })
            })
            .collect();
        Self { stop, tasks }
    }

    /// Stops the writers; the ids surely there, and those whose fate only a read tells.
    async fn stop(self) -> (Vec<i64>, Vec<i64>) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let (mut present, mut unknown) = (Vec::new(), Vec::new());
        for task in self.tasks {
            let (p, u) = task.await.unwrap();
            present.extend(p);
            unknown.extend(u);
        }
        (present, unknown)
    }
}

/// TC-CHAOS-015 (FR-IDX-003, ADR-015): two rolling restarts of three `rustegond` while six
/// indexes are built over a filled, split collection and four writers insert and delete. Each
/// node is restarted just after it was asked for an index, so builds lose their node. Every
/// build ends by itself, and every index holds exactly the documents of the collection.
#[test]
#[allow(clippy::too_many_lines)] // One scenario: fill, restart under load, compare.
fn tc_chaos_015_indexes_equal_their_base_after_rolling_restarts_during_builds() {
    const FILLED: i64 = 1000;
    let cluster = Arc::new(Cluster::new(&[]));
    let mut nodes: Vec<Option<Daemon>> = NODES.iter().map(|&id| Some(cluster.start(id))).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        for at in [300, 600, 1_000_000, 3_000_000] {
            request_split(&channel, &token, at).await;
        }
        for first in (0..FILLED).step_by(250) {
            let documents: Vec<pb::Document> = (first..first + 250)
                .map(|id| {
                    let mut d = Document::new();
                    d.insert("_id", Value::Int64(id));
                    for f in 0..WRITER_FIELDS {
                        d.insert(format!("f{f}"), Value::Int64(id % (11 + f)));
                    }
                    pb::Document {
                        rdoc: rdoc::encode(&d).unwrap(),
                    }
                })
                .collect();
            let request = || {
                let mut request = insert_into("shop", first, &token, None);
                request.get_mut().documents.clone_from(&documents);
                request
            };
            assert!(insert_acknowledged_with(&channel, first, request).await);
        }
        let grpc = Arc::new(Mutex::new(live.iter().map(|n| n.grpc).collect::<Vec<_>>()));
        let writers = Writers::start(&cluster, &grpc, &token);
        let mut lost = 0;
        for f in 0..usize::try_from(WRITER_FIELDS).unwrap() {
            let at = f % nodes.len();
            let asked = cluster.channel(nodes[at].as_ref().unwrap().grpc).await;
            let statement = format!("CREATE INDEX ix_{f} ON shop.items (f{f})");
            let asking = {
                let (token, statement) = (token.clone(), statement.clone());
                tokio::spawn(async move { execute(&asked, &token, &statement).await })
            };
            tokio::time::sleep(Duration::from_millis(150)).await;
            let node = nodes[at].take().unwrap();
            let id = node.id;
            let clean = tokio::task::block_in_place(|| node.stop());
            assert!(clean, "node {id} stopped with an error");
            lost += u32::from(asking.await.unwrap().is_err());
            let node = tokio::task::block_in_place(|| cluster.start(id));
            grpc.lock().unwrap()[at] = node.grpc;
            // The definition itself may not have been written: ask again.
            let channel = cluster.channel(node.grpc).await;
            nodes[at] = Some(node);
            let start = Instant::now();
            while let Err(e) = execute(&channel, &token, &statement).await {
                if error_detail_of(&e).is_some_and(|d| d.code == 1020) {
                    break;
                }
                assert!(start.elapsed() < PATIENCE, "{statement}: {e}");
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        let (mut present, unknown) = writers.stop().await;
        present.extend(0..FILLED);
        let channel = cluster.channel(nodes[0].as_ref().unwrap().grpc).await;
        let start = Instant::now();
        let mut before = Vec::new();
        loop {
            let listed = SchemaServiceClient::new(channel.clone())
                .list_indexes(authed(
                    pb::ListIndexesRequest {
                        database: "shop".into(),
                        collection: "items".into(),
                    },
                    &token,
                ))
                .await;
            let states: Vec<i32> = listed.map_or_else(
                |_| Vec::new(),
                |l| l.into_inner().indexes.iter().map(|i| i.state).collect(),
            );
            if states != before {
                eprintln!("TC-CHAOS-015: {states:?} after {:?}", start.elapsed());
                before.clone_from(&states);
            }
            let ready = pb::IndexState::Ready as i32;
            if states.len() >= 6 && states.iter().all(|s| *s == ready) {
                break;
            }
            // A build is found at a standstill after a minute, then they are driven one after
            // the other, about 11 s each in a debug build (PD-813).
            assert!(
                start.elapsed() < 2 * PATIENCE,
                "indexes never ready: {states:?}"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        for id in &unknown {
            if found_retrying(&channel, &token, *id).await {
                present.push(*id);
            }
        }
        eprintln!(
            "TC-CHAOS-015: {} documents, {} writes without an answer, {lost} index requests lost",
            present.len(),
            unknown.len()
        );
        assert!(lost > 0, "no build lost its node: the run proves nothing");
        for f in 0..WRITER_FIELDS {
            for v in 0..11 + f {
                let statement = format!("FROM shop.items WHERE f{f} = {v} SELECT count(*) AS n");
                let indexed = single_count_retrying(&channel, &token, &statement).await;
                let base = present.iter().filter(|id| *id % (11 + f) == v).count();
                assert_eq!(indexed, i64::try_from(base).unwrap(), "ix_{f} at {v}");
            }
        }
        let all = single_count_retrying(&channel, &token, "FROM shop.items SELECT count(*) AS n");
        assert_eq!(all.await, i64::try_from(present.len()).unwrap());
    });
    for node in nodes.into_iter().flatten() {
        assert!(node.stop(), "a node stopped with an error");
    }
}

/// TC-CHAOS-016 (FR-OPS-005, FR-REP-002, AC-OPS-005): five `rustegond`, three replicas of each
/// range. One node is decommissioned under writes and, while its replicas move, another one is
/// killed for 15 s. Every range keeps three voters throughout, at most one of them on the dead
/// node; the decommission ends; every acknowledged write is there.
#[test]
#[allow(clippy::too_many_lines)] // One scenario: leave, kill, watch, compare.
fn tc_chaos_016_a_node_leaves_while_another_one_is_killed() {
    let cluster = Arc::new(Cluster::with_nodes(
        5,
        &["range.num_replicas=3", "range.queue_interval_ms=500"],
    ));
    let mut nodes: std::collections::HashMap<u64, Daemon> =
        (1..=5).map(|id| (id, cluster.start(id))).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.values().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        create_shop(&channel, &token).await;
        execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
        for at in [1_000_000, 2_000_000, 3_000_000, 4_000_000] {
            request_split(&channel, &token, at).await;
        }
        // Range 1 is on every node (PD-672); the others come down to three voters.
        let data = async |nodes: &std::collections::HashMap<u64, Daemon>| {
            let mut ranges = std::collections::BTreeMap::new();
            // A node lists the ranges it holds; one it just left may be listed as it was.
            for node in nodes.values() {
                for range in 2..=16 {
                    if let Some(voters) = voters_on(&cluster, node, &token, range).await
                        && voters.contains(&node.id)
                    {
                        ranges.insert(range, voters);
                    }
                }
            }
            ranges.into_iter().collect::<Vec<(u64, Vec<u64>)>>()
        };
        let start = Instant::now();
        loop {
            let ranges = data(&nodes).await;
            if ranges.len() >= 4 && ranges.iter().all(|(_, v)| v.len() == 3) {
                break;
            }
            assert!(start.elapsed() < PATIENCE, "never three voters: {ranges:?}");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let grpc = Arc::new(Mutex::new(vec![nodes[&1].grpc]));
        let writers = Writers::start(&cluster, &grpc, &token);
        // The one with the most replicas leaves; the victim shares a range with it.
        let ranges = data(&nodes).await;
        let on = |id: u64| ranges.iter().filter(|(_, v)| v.contains(&id)).count();
        let leaving = (2..=5).max_by_key(|id| on(*id)).unwrap();
        let shared = ranges.iter().find(|(_, v)| v.contains(&leaving)).unwrap();
        let victim = shared
            .1
            .iter()
            .copied()
            .find(|v| *v != leaving && *v != 1)
            .unwrap();
        let path = format!("/api/v1/cluster/nodes/{leaving}/decommission");
        let (status, body) = rest_json(&cluster, nodes[&1].http, &token, "POST", &path, None).await;
        assert_eq!(status, 200, "{body}");
        tokio::time::sleep(Duration::from_millis(500)).await;
        nodes.remove(&victim).unwrap().kill();
        let killed = Instant::now();
        let mut moving = 0;
        let mut looks = 0;
        while killed.elapsed() < Duration::from_secs(15) {
            for (range, voters) in data(&nodes).await {
                assert!(voters.len() >= 3, "range {range} has voters {voters:?}");
                moving += u32::from(voters.contains(&leaving));
                looks += 1;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let back = tokio::task::block_in_place(|| cluster.start(victim));
        nodes.insert(victim, back);
        let decommissioned = |_: bool, m: &str| m == "decommissioned";
        let patience = Duration::from_secs(180);
        await_drain_state(
            &cluster,
            &nodes[&1],
            &token,
            leaving,
            patience,
            decommissioned,
        )
        .await;
        // A node that was away lists a replica it lost meanwhile until it collects it.
        let start = Instant::now();
        loop {
            let ranges = data(&nodes).await;
            let settled = |v: &Vec<u64>| v.len() == 3 && !v.contains(&leaving);
            if ranges.iter().all(|(_, v)| settled(v)) {
                eprintln!(
                    "TC-CHAOS-016: every view settled after {:?}",
                    start.elapsed()
                );
                break;
            }
            assert!(start.elapsed() < PATIENCE, "{leaving} left: {ranges:?}");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let (present, unknown) = writers.stop().await;
        eprintln!(
            "TC-CHAOS-016: node {leaving} left, node {victim} killed; {moving} of {looks} looks \
             saw a replica still to move; {} documents, {} writes without an answer",
            present.len(),
            unknown.len()
        );
        assert!(
            moving > 0,
            "the replicas had moved before the kill: nothing proved"
        );
        assert!(present.len() > 50, "no progress");
        let gateway = cluster.channel(nodes[&victim].grpc).await;
        for id in &present {
            assert!(found_retrying(&gateway, &token, *id).await, "{id}");
        }
    });
    for node in nodes.into_values() {
        assert!(node.stop(), "a node stopped with an error");
    }
}

/// [`single_count`], retrying a retryable refusal (a range still without a leader after a
/// restart) for up to `PATIENCE`.
async fn single_count_retrying(channel: &Channel, token: &str, statement: &str) -> i64 {
    let start = Instant::now();
    loop {
        match single_count(channel, token, statement).await {
            Ok(n) => return n,
            Err(e) if retryable(&e) && start.elapsed() < PATIENCE => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => panic!("{statement}: {e}"),
        }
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
            let n = single_count_retrying(ch, &token, &statement).await;
            assert!(n <= 1, "c{round} held {n} times");
            by_index += n;
        }
        // Retried like the counts above: it failed once on range 2 still without a leader
        // after node 3's restart (`RGN-3001`, gate 3 of DEC-050).
        let scanned = single_count_retrying(ch, &token, "FROM shop.items SELECT count(*) AS n").await;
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
/// three leases per node): every node reaches the mean ± 20 % (three each) and stays there for
/// 10 s. Lease balancing alone stopped at {4,3,4,2,2} (PD-746): with RF 3 on five nodes a
/// node's ranges may have no voter two leases behind; the allocator's rule 6 moves such a
/// voter toward the nodes with the fewest leases (capacity records, PD-749) and the lease
/// follows.
#[test]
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
    let voters = data_range_voters(cluster, nodes, token).await?;
    let mut counts: std::collections::BTreeMap<u64, usize> =
        nodes.iter().map(|n| (n.id, 0)).collect();
    for v in voters.values().flatten() {
        *counts.entry(*v).or_default() += 1;
    }
    Some((counts, voters.len()))
}

/// The voters of every data range (range 1 aside) as the nodes of `nodes` list them; `None`
/// while a voter does not list its range or lists other voters (a stale replica disagrees).
async fn data_range_voters(
    cluster: &Cluster,
    nodes: &[&Daemon],
    token: &str,
) -> Option<std::collections::BTreeMap<u64, Vec<u64>>> {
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
    let mut out = std::collections::BTreeMap::new();
    for (range, seen) in views {
        let voters = &seen[0].1;
        if seen.iter().any(|(_, v)| v != voters) || seen.len() != voters.len() {
            return None;
        }
        out.insert(range, voters.clone());
    }
    Some(out)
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
    // One reader per document: read in turn, slow reads of the others would count as this
    // one's unavailability (ten reads of 0.5 s are a "gap" of 5 s with every range serving).
    let probes: Vec<_> = ids
        .into_iter()
        .map(|id| {
            let (channel, token, stop) = (channel.clone(), token.clone(), Arc::clone(&stop));
            tokio::spawn(async move {
                let mut last_ok = Instant::now();
                let mut worst = Duration::ZERO;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let mut client = DocumentServiceClient::new(channel.clone());
                    let read = client.get(authed(
                        pb::GetRequest {
                            database: db.into(),
                            collection: "items".into(),
                            id: Some(pb::Value {
                                rdoc_value: rdoc::encode_value(&Value::Int64(id)).unwrap(),
                            }),
                            consistency: Some(pb::ReadConsistency {
                                level: pb::ReadConsistencyLevel::Linearizable as i32,
                                max_staleness_ms: None,
                                at: None,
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
                    worst = worst.max(now - last_ok);
                    if ok {
                        last_ok = now;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                (id, worst)
            })
        })
        .collect();
    let mut out = Vec::new();
    for probe in probes {
        out.push(probe.await.unwrap());
    }
    out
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
    // On range 1's leader: each node of `https` in turn until one accepts (RGN-3002 elsewhere).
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

/// TC-MDC-001's layout: two nodes per zone, `a` = 1, 2; `b` = 3, 4; `c` = 5, 6.
fn mdc_zone(id: u64) -> String {
    ["a", "b", "c"][usize::try_from((id - 1) / 2).unwrap()].to_owned()
}

/// Node `id` started with `node.locality = region=eu,zone=<zone>`.
fn start_in_zone(cluster: &Cluster, id: u64, zone: &str) -> Daemon {
    let flag = format!("node.locality=region=eu,zone={zone}");
    Daemon::spawn(id, cluster.command(id, &["--set", &flag]))
}

/// Creates `shop.items`, splits it at 100, 200, …, `100 × splits` and writes one document at
/// 1 and at each split point; returns their ids.
async fn split_shop(channel: &Channel, token: &str, splits: i64) -> Vec<i64> {
    SchemaServiceClient::new(channel.clone())
        .create_database(authed(
            CreateDatabaseRequest {
                name: "shop".into(),
                ..CreateDatabaseRequest::default()
            },
            token,
        ))
        .await
        .unwrap_or_else(|e| panic!("create shop: {e}"));
    execute_retrying(channel, token, "CREATE COLLECTION shop.items").await;
    for k in 1..=splits {
        request_split(channel, token, 100 * k).await;
    }
    let ids: Vec<i64> = std::iter::once(1)
        .chain((1..=splits).map(|k| 100 * k))
        .collect();
    for id in &ids {
        assert!(
            insert_acknowledged_with(channel, *id, || insert_into("shop", *id, token, None)).await,
            "insert {id}"
        );
    }
    ids
}

/// Waits (at most `patience`) until at least `ranges` data ranges are listed, each with three
/// voters in three distinct zones of `zone_of` (AC-MDC-001: diversity maximal); returns them.
async fn await_one_voter_per_zone(
    cluster: &Cluster,
    nodes: &[&Daemon],
    token: &str,
    ranges: usize,
    zone_of: impl Fn(u64) -> String,
    patience: Duration,
) -> std::collections::BTreeMap<u64, Vec<u64>> {
    let start = Instant::now();
    let mut last = None;
    loop {
        if let Some(voters) = data_range_voters(cluster, nodes, token).await {
            let spread = voters.values().all(|v| {
                let zones: std::collections::BTreeSet<String> =
                    v.iter().map(|id| zone_of(*id)).collect();
                v.len() == 3 && zones.len() == 3
            });
            if voters.len() >= ranges && spread {
                return voters;
            }
            last = Some(voters);
        }
        assert!(
            start.elapsed() < patience,
            "the data ranges never had one voter per zone: {last:?}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// TC-MDC-001, AC-MDC-001 (FR-MDC-001; distributed-architecture.md §5 "Node-declared
/// localities", PD-770): six `rustegond` in three zones, each declaring its own locality
/// (`node.locality = region=eu,zone=a|b|c`, two nodes per zone, no `cluster.localities`),
/// `range.num_replicas = 3`. `shop.items` split at 100…600: every data range ends with one
/// voter per zone. Then zone `c` goes down whole (both nodes killed): every document is read
/// back and every range takes a new write through node 1.
#[test]
#[allow(clippy::too_many_lines)]
fn tc_mdc_001_six_nodes_in_three_zones_one_voter_per_zone_survive_a_zone() {
    const SPLITS: i64 = 6;
    let cluster = Cluster::with_nodes(6, &["range.num_replicas=3", "range.queue_interval_ms=500"]);
    let mut nodes: Vec<Option<Daemon>> = (1..=6)
        .map(|id| Some(start_in_zone(&cluster, id, &mdc_zone(id))))
        .collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        let ids = split_shop(&channel, &token, SPLITS).await;
        let placed = await_one_voter_per_zone(
            &cluster,
            &live,
            &token,
            usize::try_from(SPLITS).unwrap(),
            mdc_zone,
            Duration::from_secs(240),
        )
        .await;
        drop(live);
        // Zone c goes down whole.
        for victim in [5, 6] {
            nodes[victim - 1].take().unwrap().kill();
        }
        let gateway = cluster.channel(nodes[0].as_ref().unwrap().grpc).await;
        for id in &ids {
            assert!(
                found_in_retrying(&gateway, &token, "shop", *id).await,
                "shop/{id} after zone c went down"
            );
        }
        // A new write in every range (an unknown outcome takes the next id).
        for id in &ids {
            let mut written = false;
            for next in id + 1..id + 6 {
                if insert_acknowledged_with(&gateway, next, || {
                    insert_into("shop", next, &token, None)
                })
                .await
                {
                    written = true;
                    break;
                }
            }
            assert!(written, "no write acknowledged next to shop/{id}");
        }
        eprintln!("TC-MDC-001: voters per data range {placed:?}; zone c down, every range served");
    });
    for node in nodes.into_iter().flatten() {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// TC-MDC-001, PD-770: an entry of `cluster.localities` overrides the record the node
/// publishes. Four `rustegond`, RF 3: nodes 1, 2, 3 declare zones a, b, c and node 4 declares
/// zone a, but `cluster.localities` (on every node) puts node 4 in zone c. Every data range
/// ends with one voter per zone of the override: nodes 1 and 2 in every range, 3 or 4 for the
/// third. Read by the records instead, node 4 would share zone a with node 1 and ranges would
/// hold 2 and 3 and either 1 or 4.
#[test]
fn tc_mdc_001_cluster_localities_entry_overrides_the_nodes_record() {
    const SPLITS: i64 = 4;
    let cluster = Cluster::with_nodes(
        4,
        &[
            "range.num_replicas=3",
            "range.queue_interval_ms=500",
            "cluster.localities=4:region=eu;zone=c",
        ],
    );
    let declared = |id: u64| ["a", "b", "c", "a"][usize::try_from(id - 1).unwrap()];
    let effective = |id: u64| ["a", "b", "c", "c"][usize::try_from(id - 1).unwrap()].to_owned();
    let nodes: Vec<Daemon> = (1..=4)
        .map(|id| start_in_zone(&cluster, id, declared(id)))
        .collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, channel, token) = leader(&cluster, &live).await;
        split_shop(&channel, &token, SPLITS).await;
        let placed = await_one_voter_per_zone(
            &cluster,
            &live,
            &token,
            usize::try_from(SPLITS).unwrap(),
            effective,
            Duration::from_secs(240),
        )
        .await;
        eprintln!("TC-MDC-001 override: voters per data range {placed:?}");
        // DEC-050 (5): `GET /cluster/members` shows each node's locality as the allocator
        // sees it, node 4's from `cluster.localities` rather than its own record.
        let want: Vec<(u64, String)> = (1..=4)
            .map(|id| (id, format!("region=eu,zone={}", effective(id))))
            .collect();
        let start = Instant::now();
        loop {
            let (status, body) = rest_json(
                &cluster,
                nodes[0].http,
                &token,
                "GET",
                "/api/v1/cluster/members",
                None,
            )
            .await;
            let got: Vec<(u64, String)> = body["members"]
                .as_array()
                .map(|m| {
                    m.iter()
                        .filter_map(|n| {
                            Some((n["nodeId"].as_u64()?, n["locality"].as_str()?.to_owned()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            if status == 200 && got == want {
                break;
            }
            assert!(start.elapsed() < PATIENCE, "localities {status} {body}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// TC-MDC-001, PD-770: a `node.locality` the node cannot declare is refused at start, before
/// the store opens: no `=`, an empty value, and a value longer than the locality record holds
/// (255 bytes).
#[test]
fn tc_mdc_001_malformed_node_locality_is_refused_at_start() {
    let cluster = Cluster::new(&[]);
    let long = format!("node.locality=zone={}", "z".repeat(256));
    for bad in [
        "node.locality=zone",
        "node.locality=region=eu,zone=",
        long.as_str(),
    ] {
        let out = cluster
            .command(1, &["--set", bad])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{bad}: {stderr}");
        assert!(stderr.contains("RGN-1001"), "{bad}: {stderr}");
        assert!(stderr.contains("node.locality"), "{bad}: {stderr}");
        assert!(!cluster.dir(1).join("data").join("store").exists(), "{bad}");
    }
}

/// Waits (at most `patience`) until `check` accepts the target's view of XDC stream `name`;
/// returns it.
async fn await_stream(
    channel: &Channel,
    token: &str,
    name: &str,
    patience: Duration,
    check: impl Fn(&pb::StreamStatus) -> bool,
) -> pb::StreamStatus {
    let start = Instant::now();
    loop {
        let got = XdcServiceClient::new(channel.clone())
            .get_stream(authed(pb::GetStreamRequest { name: name.into() }, token))
            .await;
        if let Ok(r) = &got
            && let Some(s) = &r.get_ref().stream
            && check(s)
        {
            return s.clone();
        }
        assert!(
            start.elapsed() < patience,
            "stream {name} never reached the state wanted: {got:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Polls the target until `db.items/{id}` is there; how long it took.
async fn await_document(channel: &Channel, token: &str, db: &str, id: i64) -> Duration {
    let start = Instant::now();
    while !found_in(channel, token, db, id).await {
        assert!(start.elapsed() < PATIENCE, "{db}/{id} never arrived");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    start.elapsed()
}

/// TC-MDC-006, TC-MDC-005, TC-CON-008, TC-CON-012, AC-MDC-004 (FR-MDC-004, FR-CON-002;
/// ADR-049): two one-member clusters, each with its own CA. The target creates a stream from
/// the source database `orders` (TLS checked against the source's CA, an API key of the
/// source's administrator) into `dr`; the bootstrap copies 50 documents. A write acknowledged
/// with `ASYNC_CROSS_DC` on the source reaches the target (TC-CON-008/012); a probe document's
/// arrival bounds the reported lag (TC-MDC-005). The target refuses user writes
/// (`RGN-2009 reason = xdc_target`). Under a load of two-document transactions on the source,
/// the stream fails over: the target holds every pair whole or not at all (a consistent cut),
/// reports the cut, and takes writes. DEC-050 (3): the source is addressed by host name
/// (`localhost:<port>`), and both clusters run with the `[xdc]` keys set.
#[test]
#[allow(clippy::too_many_lines)]
fn tc_mdc_006_xdc_stream_bootstraps_follows_and_fails_over_at_a_consistent_cut() {
    let src = Cluster::with_nodes(1, &["xdc.max_retention_secs=3600"]);
    let dst = Cluster::with_nodes(1, &["xdc.poll_interval_ms=200"]);
    let s1 = src.start(1);
    let d1 = dst.start(1);
    runtime().block_on(async {
        let (_, sch, stoken) = leader(&src, &[&s1]).await;
        let (_, dch, dtoken) = leader(&dst, &[&d1]).await;
        SchemaServiceClient::new(sch.clone())
            .create_database(authed(
                CreateDatabaseRequest {
                    name: "orders".into(),
                    ..CreateDatabaseRequest::default()
                },
                &stoken,
            ))
            .await
            .unwrap();
        execute_retrying(&sch, &stoken, "CREATE COLLECTION orders.items").await;
        for id in 0..50 {
            assert!(
                insert_acknowledged_with(&sch, id, || insert_into("orders", id, &stoken, None))
                    .await
            );
        }
        let key = AdminServiceClient::new(sch.clone())
            .create_api_key(authed(
                pb::CreateApiKeyRequest {
                    description: "xdc to dr".into(),
                    roles: vec![pb::RoleGrant {
                        role: "root".into(),
                        resource: "cluster".into(),
                    }],
                    ..pb::CreateApiKeyRequest::default()
                },
                &stoken,
            ))
            .await
            .unwrap()
            .into_inner()
            .secret;
        let ca = std::fs::read_to_string(src.dir(1).join("certs").join("ca.crt")).unwrap();
        let name = "orders-dr";
        XdcServiceClient::new(dch.clone())
            .create_stream(authed(
                pb::CreateStreamRequest {
                    spec: Some(pb::StreamSpec {
                        name: name.into(),
                        source_addresses: vec![format!("localhost:{}", s1.grpc.port())],
                        source_server_name: "localhost".into(),
                        source_ca_pem: ca,
                        source_api_key: key,
                        source_database: "orders".into(),
                        target_database: "dr".into(),
                    }),
                },
                &dtoken,
            ))
            .await
            .unwrap();
        let running = |s: &pb::StreamStatus| s.state == pb::StreamState::Running as i32;
        await_stream(&dch, &dtoken, name, PATIENCE, running).await;
        for id in 0..50 {
            assert!(
                found_in(&dch, &dtoken, "dr", id).await,
                "bootstrap: dr/{id}"
            );
        }
        // TC-CON-008/012: acknowledged at the local commit, then on the target.
        let mut async_write = insert_into("orders", 1000, &stoken, None);
        async_write.get_mut().options = Some(pb::WriteOptions {
            write_concern: pb::WriteConcern::AsyncCrossDc as i32,
        });
        DocumentServiceClient::new(sch.clone())
            .insert(async_write)
            .await
            .unwrap();
        await_document(&dch, &dtoken, "dr", 1000).await;
        // TC-MDC-005: the probe's arrival bounds the reported lag.
        assert!(
            insert_acknowledged_with(&sch, 2000, || insert_into("orders", 2000, &stoken, None))
                .await
        );
        let measured = await_document(&dch, &dtoken, "dr", 2000).await;
        let status = await_stream(&dch, &dtoken, name, PATIENCE, running).await;
        eprintln!(
            "TC-MDC-005: probe arrived after {measured:?}; reported lag {:.3} s",
            status.lag_seconds
        );
        assert!(
            status.lag_seconds >= 0.0 && status.lag_seconds <= measured.as_secs_f64() + 2.0,
            "lag {} against the probe's {measured:?}",
            status.lag_seconds
        );
        let metrics = rest_raw(&dst, d1.http, &dtoken, "GET", "/metrics", None).await;
        assert!(
            metrics.contains("rustegon_xdc_lag_seconds{stream=\"orders-dr\"}"),
            "{metrics}"
        );
        // The target is fenced.
        let fenced = DocumentServiceClient::new(dch.clone())
            .insert(insert_into("dr", 5000, &dtoken, None))
            .await
            .unwrap_err();
        let detail = error_detail_of(&fenced).unwrap();
        assert_eq!(detail.code, 2009, "{fenced:?}");
        assert_eq!(detail.details["reason"], "xdc_target");
        // TC-MDC-006: two-document transactions under way, then the failover.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let (ch, token, stop) = (sch.clone(), stoken.clone(), Arc::clone(&stop));
            tokio::spawn(async move {
                let mut pairs = 0i64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let mut txns = TransactionServiceClient::new(ch.clone());
                    let Ok(begun) = txns
                        .begin(authed(pb::BeginRequest::default(), &token))
                        .await
                    else {
                        continue;
                    };
                    let txn = begun.into_inner().txn_id;
                    let (a, b) = (10_000 + 2 * pairs, 10_001 + 2 * pairs);
                    for id in [a, b] {
                        DocumentServiceClient::new(ch.clone())
                            .insert(insert_into("orders", id, &token, Some(&txn)))
                            .await
                            .unwrap();
                    }
                    txns.commit(authed(pb::CommitRequest { txn_id: txn }, &token))
                        .await
                        .unwrap();
                    pairs += 1;
                }
                pairs
            })
        };
        // Under way on the target (the frontier trails the closed timestamp, about 3 s), then
        // one more second of load before the failover.
        await_document(&dch, &dtoken, "dr", 10_000).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let failed_over = XdcServiceClient::new(dch.clone())
            .failover(authed(pb::FailoverRequest { name: name.into() }, &dtoken))
            .await
            .unwrap()
            .into_inner();
        tokio::time::sleep(Duration::from_secs(1)).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let pairs = writer.await.unwrap();
        let mut whole = 0;
        for i in 0..pairs {
            let a = found_in(&dch, &dtoken, "dr", 10_000 + 2 * i).await;
            let b = found_in(&dch, &dtoken, "dr", 10_001 + 2 * i).await;
            assert_eq!(a, b, "pair {i} split by the cut");
            whole += usize::from(a);
        }
        eprintln!(
            "TC-MDC-006: {pairs} pairs written, {whole} on the target at the cut {}",
            failed_over.causality_token
        );
        assert!(whole > 0, "no pair reached the target before the failover");
        let i64_whole = i64::try_from(whole).unwrap();
        assert!(i64_whole < pairs, "the writer ran past the failover");
        let status = await_stream(&dch, &dtoken, name, PATIENCE, |s| {
            s.state == pb::StreamState::FailedOver as i32
        })
        .await;
        assert_eq!(status.frontier, failed_over.cut);
        DocumentServiceClient::new(dch.clone())
            .insert(insert_into("dr", 5000, &dtoken, None))
            .await
            .unwrap();
    });
    for node in [s1, d1] {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// The `job started` lines of XDC stream jobs in node `id`'s log.
fn xdc_job_starts(cluster: &Cluster, id: u64) -> usize {
    node_log(cluster, id)
        .iter()
        .filter(|l| l["msg"] == "job started" && l["kind"] == "xdc_stream")
        .count()
}

/// Waits (at most `PATIENCE`) for a node of `ids` to log one more XDC job start than `seen`
/// holds for it: the node now running the stream. Records the new count.
async fn await_xdc_runner(
    cluster: &Cluster,
    ids: &[u64],
    seen: &mut std::collections::BTreeMap<u64, usize>,
) -> u64 {
    let start = Instant::now();
    loop {
        for &id in ids {
            let n = xdc_job_starts(cluster, id);
            if n > seen.get(&id).copied().unwrap_or(0) {
                seen.insert(id, n);
                return id;
            }
        }
        assert!(
            start.elapsed() < PATIENCE,
            "no node of {ids:?} took the XDC job"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The target's view of stream `name` through `channel`.
async fn stream_status(channel: &Channel, token: &str, name: &str) -> pb::StreamStatus {
    XdcServiceClient::new(channel.clone())
        .get_stream(authed(pb::GetStreamRequest { name: name.into() }, token))
        .await
        .unwrap()
        .into_inner()
        .stream
        .unwrap()
}

/// DEC-050 (4), ADR-049 point 2, TC-MDC-006 (adoption): the stream job of a three-node target
/// survives the kill (no shutdown) of the node running it, three times. Round 1 kills it once
/// the bootstrap of 20 000 documents has applied its first pages, and checks the stream has no
/// frontier yet (the kill landed inside the bootstrap). Rounds 2 and 3 kill it under a load of
/// two-document transactions on the source, at a random point of its step loop (50 ms
/// polls). Each time another node adopts the job after its lease (30 s) and the killed node
/// restarts. After the writer stops, the target holds every acknowledged pair and a sample of
/// the bootstrap: nothing was lost or split by an interrupted step. The job changed node for
/// the kills only: no step outlasted its lease (PD-801; one start more is allowed, for a lease
/// lost while the cluster elects).
#[test]
#[allow(clippy::too_many_lines)]
fn tc_mdc_006_xdc_job_is_adopted_after_its_node_is_killed_during_steps() {
    // Enough that the kill lands inside the bootstrap: a page is one command since ADR-056.
    const DOCS: i64 = 20_000;
    const ROUNDS: usize = 3;
    const PAIRS_FROM: i64 = 1_000_000;
    let src = Cluster::with_nodes(1, &[]);
    let dst = Cluster::new(&["xdc.poll_interval_ms=50"]);
    let s1 = src.start(1);
    let mut targets: std::collections::BTreeMap<u64, Daemon> =
        NODES.iter().map(|&id| (id, dst.start(id))).collect();
    let ids = |t: &std::collections::BTreeMap<u64, Daemon>| t.keys().copied().collect::<Vec<_>>();
    runtime().block_on(async {
        let (_, sch, stoken) = leader(&src, &[&s1]).await;
        create_shop(&sch, &stoken).await;
        for start in (0..DOCS).step_by(500) {
            insert_padded(&sch, &stoken, start..start + 500).await;
        }
        let key = AdminServiceClient::new(sch.clone())
            .create_api_key(authed(
                pb::CreateApiKeyRequest {
                    description: "xdc to dr".into(),
                    roles: vec![pb::RoleGrant {
                        role: "root".into(),
                        resource: "cluster".into(),
                    }],
                    ..pb::CreateApiKeyRequest::default()
                },
                &stoken,
            ))
            .await
            .unwrap()
            .into_inner()
            .secret;
        let ca = std::fs::read_to_string(src.dir(1).join("certs").join("ca.crt")).unwrap();
        let name = "shop-dr";
        let live: Vec<&Daemon> = targets.values().collect();
        let (_, dch, dtoken) = leader(&dst, &live).await;
        XdcServiceClient::new(dch.clone())
            .create_stream(authed(
                pb::CreateStreamRequest {
                    spec: Some(pb::StreamSpec {
                        name: name.into(),
                        source_addresses: vec![s1.grpc.to_string()],
                        source_server_name: "localhost".into(),
                        source_ca_pem: ca,
                        source_api_key: key,
                        source_database: "shop".into(),
                        target_database: "dr".into(),
                    }),
                },
                &dtoken,
            ))
            .await
            .unwrap();
        let mut seen = std::collections::BTreeMap::new();
        let mut runners = vec![await_xdc_runner(&dst, &ids(&targets), &mut seen).await];
        // Round 1: inside the bootstrap, once a first page is on the target.
        let sample: Vec<i64> = (0..DOCS).step_by(2_500).collect();
        let started = Instant::now();
        'applied: loop {
            for &id in &sample {
                // `items` appears on the target with its first document.
                if try_found_in(&dch, &dtoken, "dr", id).await.unwrap_or(false) {
                    break 'applied;
                }
            }
            assert!(
                started.elapsed() < PATIENCE,
                "the bootstrap applied nothing"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut writer = None;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        for round in 0..ROUNDS {
            let runner = *runners.last().unwrap();
            targets.remove(&runner).unwrap().kill();
            let live: Vec<&Daemon> = targets.values().collect();
            let (_, dch, dtoken) = leader(&dst, &live).await;
            if round == 0 {
                let status = stream_status(&dch, &dtoken, name).await;
                assert!(
                    status.frontier.is_none()
                        && status.state == pb::StreamState::Bootstrapping as i32,
                    "the kill came after the bootstrap: {status:?}"
                );
            }
            runners.push(await_xdc_runner(&dst, &ids(&targets), &mut seen).await);
            targets.insert(runner, dst.start(runner));
            if round == 0 {
                // Rounds 2 and 3 run under a load of two-document transactions.
                await_stream(&dch, &dtoken, name, PATIENCE, |s| {
                    s.state == pb::StreamState::Running as i32
                })
                .await;
                let (ch, token, stop) = (sch.clone(), stoken.clone(), Arc::clone(&stop));
                writer = Some(tokio::spawn(async move {
                    let mut pairs = 0i64;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let mut txns = TransactionServiceClient::new(ch.clone());
                        let Ok(begun) = txns
                            .begin(authed(pb::BeginRequest::default(), &token))
                            .await
                        else {
                            continue;
                        };
                        let txn = begun.into_inner().txn_id;
                        let (a, b) = (PAIRS_FROM + 2 * pairs, PAIRS_FROM + 1 + 2 * pairs);
                        for id in [a, b] {
                            DocumentServiceClient::new(ch.clone())
                                .insert(insert_into("shop", id, &token, Some(&txn)))
                                .await
                                .unwrap();
                        }
                        txns.commit(authed(pb::CommitRequest { txn_id: txn }, &token))
                            .await
                            .unwrap();
                        pairs += 1;
                        // Fewer pairs to check at the end; the steps still run under load.
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    pairs
                }));
            }
            // The adopter is under way with the load before the next kill.
            let at = |s: &pb::StreamStatus| s.frontier.map(|f| (f.wall_ns, f.logical));
            let before = at(&stream_status(&dch, &dtoken, name).await);
            await_stream(&dch, &dtoken, name, PATIENCE, |s| {
                s.state == pb::StreamState::Running as i32 && at(s) > before
            })
            .await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let pairs = writer.unwrap().await.unwrap();
        let live: Vec<&Daemon> = targets.values().collect();
        let (_, dch, dtoken) = leader(&dst, &live).await;
        await_document(&dch, &dtoken, "dr", PAIRS_FROM + 2 * pairs - 1).await;
        for i in 0..pairs {
            for id in [PAIRS_FROM + 2 * i, PAIRS_FROM + 1 + 2 * i] {
                assert!(
                    found_in(&dch, &dtoken, "dr", id).await,
                    "pair {i}: {id} missing"
                );
            }
        }
        for id in sample.iter().copied().chain([DOCS - 1]) {
            assert!(
                found_in(&dch, &dtoken, "dr", id).await,
                "bootstrap document {id} missing"
            );
        }
        let starts: usize = NODES.iter().map(|&id| xdc_job_starts(&dst, id)).sum();
        eprintln!(
            "DEC-050 (4): job runners {runners:?}, {starts} job starts, {pairs} pairs, all on \
             the target"
        );
        assert!(
            starts <= ROUNDS + 2,
            "the job changed node without a kill: {starts} starts for {ROUNDS} kills"
        );
    });
    assert!(s1.stop(), "source stopped with an error");
    for (id, node) in targets {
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
            self.set(cut, |a, b| a == id || b == id);
        }

        /// Cuts (or heals) the links `which` chooses by the ids of their two ends.
        fn set(&self, cut: bool, which: impl Fn(u64, u64) -> bool) {
            for (a, row) in (1u64..).zip(&self.cut) {
                for (b, link) in (1u64..).zip(row) {
                    if which(a, b) {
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
        /// Microseconds since `start` at which the longest gap ended.
        max_gap_end: AtomicU64,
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
            let gap = at.saturating_sub(last);
            if self.max_gap.fetch_max(gap, Ordering::Relaxed) < gap {
                self.max_gap_end.store(at, Ordering::Relaxed);
            }
        }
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
                    at: None,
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

    /// The faults of a run: `RGN_CHAOS_FAULTS` (comma separated), else `default`.
    fn fault_kinds(default: &[&'static str]) -> Vec<&'static str> {
        const ALL: [&str; 17] = [
            "slow-disk",
            "full-disk",
            "write-errors",
            "read-errors",
            "power-loss",
            "kill",
            "kill-leader",
            "partition",
            "flap",
            "disk-loss",
            "majority",
            "bridge",
            "pause",
            "pause-leader",
            "skew",
            "loss",
            "loss-all",
        ];
        let Ok(names) = std::env::var("RGN_CHAOS_FAULTS") else {
            return default.to_vec();
        };
        let known = |name: &str| ALL.into_iter().find(|k| *k == name);
        names
            .split(',')
            .map(|name| known(name).unwrap_or_else(|| panic!("RGN_CHAOS_FAULTS: {name:?}")))
            .collect()
    }

    /// Runs a tool of the Linux campaigns (`kill`, `tc`).
    fn tool(program: &str, args: &str) {
        let status = Command::new(program).args(args.split_whitespace()).status();
        assert!(status.is_ok_and(|s| s.success()), "{program} {args}");
    }

    /// A disk of its own for the data of each node (`RGN_CHAOS_DISKS`, chaos-testing.md §6): an
    /// image file behind a device-mapper target, whose table is the fault. The container has to
    /// be privileged; the devices belong to the machine, so they go with this value.
    struct Disks {
        /// By node: device name, loop device, sectors, mount point.
        of: HashMap<u64, (String, String, u64, PathBuf)>,
    }

    impl Disks {
        const BYTES: u64 = 4 << 30;

        fn new(cluster: &Cluster, ids: &[u64]) -> Self {
            let mut disks = Self { of: HashMap::new() };
            if std::env::var_os("RGN_CHAOS_DISKS").is_none() {
                return disks;
            }
            for &id in ids {
                let image = cluster.dir(id).join("disk.img");
                std::fs::File::create(&image)
                    .unwrap()
                    .set_len(Self::BYTES)
                    .unwrap();
                // Another container may take the free device it found: ask again. The machine
                // shows a container eight of them, so two of these runs fit at a time.
                let device = (0..20).find_map(|_| {
                    let mut losetup = Command::new("losetup");
                    let made = losetup.args(["-f", "--show"]).arg(&image).output().unwrap();
                    let device = String::from_utf8(made.stdout).unwrap().trim().to_owned();
                    std::thread::sleep(Duration::from_millis(100));
                    device.starts_with("/dev/loop").then_some(device)
                });
                let device = device.expect("a free loop device");
                // The names are the machine's: the host name is the container's id.
                let host = std::fs::read_to_string("/etc/hostname").unwrap();
                let name = format!("rgnchaos-{}-{id}", host.trim());
                let at = cluster.dir(id).join("data");
                std::fs::create_dir_all(&at).unwrap();
                let disk = (name.clone(), device, Self::BYTES / 512, at.clone());
                let table = Self::healthy(&disk);
                run("dmsetup", &["create", &name, "--table", &table]);
                // No udev in a container.
                run("dmsetup", &["mknodes", &name]);
                disks.of.insert(id, disk);
                run("mkfs.ext4", &["-q", &format!("/dev/mapper/{name}")]);
                disks.mount(id);
                std::fs::remove_dir(at.join("lost+found")).unwrap();
            }
            disks
        }

        fn healthy((_, device, sectors, _): &(String, String, u64, PathBuf)) -> String {
            format!("0 {sectors} linear {device} 0")
        }

        fn mount(&self, id: u64) {
            let (name, _, _, at) = &self.of[&id];
            run(
                "mount",
                &[&format!("/dev/mapper/{name}"), at.to_str().unwrap()],
            );
        }

        fn unmount(&self, id: u64) {
            run("umount", &[self.of[&id].3.to_str().unwrap()]);
        }

        /// Switches the table; `target` gets the device and is `linear` when healed.
        fn table(&self, id: u64, target: impl Fn(&str) -> String) {
            let (name, device, sectors, _) = &self.of[&id];
            let table = format!("0 {sectors} {}", target(device));
            run("dmsetup", &["suspend", name]);
            run("dmsetup", &["load", name, "--table", &table]);
            run("dmsetup", &["resume", name]);
        }

        fn heal(&self, id: u64) {
            self.table(id, |device| format!("linear {device} 0"));
        }
    }

    impl Drop for Disks {
        fn drop(&mut self) {
            for (name, device, _, at) in self.of.values() {
                // A failed test keeps the logs: they go with the disk otherwise.
                let kept = at.with_extension("logs");
                if std::thread::panicking() {
                    let _ = Command::new("cp")
                        .arg("-r")
                        .arg(at.join("logs"))
                        .arg(&kept)
                        .status();
                }
                for (program, args) in [
                    ("umount", vec!["-l", at.to_str().unwrap()]),
                    ("dmsetup", vec!["remove", "--force", "--retry", name]),
                    ("losetup", vec!["-d", device]),
                ] {
                    let _ = Command::new(program).args(args).status();
                }
                let _ = std::fs::rename(&kept, at.join("logs"));
            }
        }
    }

    fn run(program: &str, args: &[&str]) {
        let status = Command::new(program).args(args).status();
        assert!(status.is_ok_and(|s| s.success()), "{program} {args:?}");
    }

    /// One fault of `kind` on the disk of `victim`, or on every disk (`power-loss`), healed
    /// before it returns, with every node up again.
    async fn inject_disk(kind: &str, victim: u64, disks: &Disks, nodes: &mut Nodes) {
        let secs = |n| tokio::time::sleep(Duration::from_secs(n));
        match kind {
            // TC-CHAOS-009: every read and write takes 200 ms more.
            "slow-disk" => {
                disks.table(victim, |device| format!("delay {device} 0 200"));
                secs(30).await;
                disks.heal(victim);
            }
            // TC-CHAOS-012: 8 MiB left, far below a quarter of `storage.min_free_space`.
            "full-disk" => {
                let at = &disks.of[&victim].3;
                let free = StdFileSystem.volume_space(at).unwrap().unwrap().free;
                let ballast = at.join("ballast");
                let size = free.saturating_sub(8 << 20).to_string();
                run("fallocate", &["-l", &size, ballast.to_str().unwrap()]);
                secs(30).await;
                std::fs::remove_file(ballast).unwrap();
                let status = nodes.running.get_mut(&victim).unwrap().child.try_wait();
                assert_eq!(
                    status.unwrap(),
                    None,
                    "node {victim} did not survive a full disk"
                );
            }
            // TC-CHAOS-011: the first failed sync ends the process with code 3 (ADR-053).
            "write-errors" => {
                disks.table(victim, |d| format!("flakey {d} 0 0 3600 1 error_writes"));
                let begun = Instant::now();
                let status = loop {
                    let child = &mut nodes.running.get_mut(&victim).unwrap().child;
                    if let Some(status) = child.try_wait().unwrap() {
                        break status;
                    }
                    assert!(
                        begun.elapsed() < Duration::from_secs(60),
                        "node {victim} stays up"
                    );
                    tokio::time::sleep(Duration::from_millis(100)).await;
                };
                eprintln!(
                    "chaos: node {victim} left after {:?}: {status}",
                    begun.elapsed()
                );
                assert_eq!(status.code(), Some(3), "node {victim}");
                nodes.kill(victim);
                disks.unmount(victim);
                disks.heal(victim);
                disks.mount(victim);
                nodes.start(victim);
            }
            // TC-CHAOS-010: what a node reads from its disk fails. It may rebuild the replica or
            // leave; either way the others answer.
            "read-errors" => {
                std::fs::write("/proc/sys/vm/drop_caches", "1").unwrap();
                disks.table(victim, |d| format!("flakey {d} 0 0 3600 1 error_reads"));
                secs(20).await;
                let child = &mut nodes.running.get_mut(&victim).unwrap().child;
                let left = child.try_wait().unwrap();
                eprintln!("chaos: node {victim} with read errors: {left:?}");
                nodes.kill(victim);
                disks.unmount(victim);
                disks.heal(victim);
                disks.mount(victim);
                nodes.start(victim);
            }
            // TC-CHAOS-014: every machine loses power at once. The devices freeze first, so no
            // sync can end, then the processes die; what the page cache still held fails against
            // a dead device and is gone. A drive that lies about its cache is not covered.
            "power-loss" => {
                let ids = nodes.ids();
                for id in &ids {
                    let name = &disks.of[id].0;
                    run("dmsetup", &["suspend", "--noflush", "--nolockfs", name]);
                }
                for id in &ids {
                    // Not waited for: a thread in a frozen sync cannot die yet.
                    tool("kill", &format!("-KILL {}", nodes.running[id].child.id()));
                }
                for id in &ids {
                    let (name, _, sectors, _) = &disks.of[id];
                    run(
                        "dmsetup",
                        &["load", name, "--table", &format!("0 {sectors} error")],
                    );
                    run("dmsetup", &["resume", name]);
                    nodes.kill(*id);
                    disks.unmount(*id);
                    disks.heal(*id);
                    disks.mount(*id);
                }
                for id in &ids {
                    nodes.start(*id);
                }
            }
            other => panic!("fault {other}"),
        }
    }

    /// TC-CHAOS-009, ADR-055 on a real slow disk: the leases of its node leave within two
    /// minutes, do not return while it is slow nor soon after, and return once it is well.
    /// Writes go on throughout. 40 ms more per read and write make a sync about 170 ms: the node
    /// stays live and the rule is what moves the leases. (With the 200 ms of the campaign's
    /// `slow-disk` a sync takes 0.8 s, the heartbeats fail and the failover comes first.)
    #[test]
    #[ignore = "needs Linux and a privileged container: scripts/chaos-linux.sh slow"]
    fn tc_chaos_009_leases_leave_a_slow_disk_and_come_back() {
        assert!(std::env::var_os("RGN_CHAOS_DISKS").is_some());
        let cluster = Cluster::new(&[]);
        let disks = Disks::new(&cluster, &NODES);
        let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
        runtime().block_on(async {
            let live: Vec<&Daemon> = nodes.iter().collect();
            let (_, channel, token) = leader(&cluster, &live).await;
            split_shop(&channel, &token, 5).await;
            let (slow, other) = (live[0], live[1]);
            let holds = async || {
                let holders = leaseholders(&cluster, other, &token).await;
                holders.contains(&Some(slow.id))
            };
            let await_lease = async |held: bool, patience: u64| {
                let start = Instant::now();
                while holds().await != held {
                    let waited = start.elapsed();
                    assert!(
                        waited < Duration::from_secs(patience),
                        "lease held: {held}?"
                    );
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            };
            await_lease(true, 60).await;
            let begun = Instant::now();
            disks.table(slow.id, |device| format!("delay {device} 0 40"));
            await_slow_disk(&cluster, slow, &token, true, PATIENCE).await;
            let found = Instant::now();
            await_lease(false, 60).await;
            eprintln!(
                "chaos: slow after {:?}, without leases after {:?}",
                found - begun,
                begun.elapsed()
            );
            let gateway = cluster.channel(other.grpc).await;
            let mut slowest = Duration::ZERO;
            let mut next = 1000;
            // Healed half a minute later; none returns before the 5 minutes are over, less what
            // `/metrics` of the slow node took to say so.
            while found.elapsed() < Duration::from_secs(240) {
                if found.elapsed() > Duration::from_secs(30) && next < 100_000 {
                    disks.heal(slow.id);
                    next = 100_000;
                }
                let start = Instant::now();
                assert!(insert_acknowledged(&gateway, &token, next).await);
                slowest = slowest.max(start.elapsed());
                next += 1;
                // Its record was written before it handed over (ADR-055 note 6): none comes back.
                assert!(
                    !holds().await,
                    "a lease returned after {:?}",
                    found.elapsed()
                );
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            await_slow_disk(&cluster, slow, &token, false, PATIENCE).await;
            await_lease(true, 60).await;
            eprintln!(
                "chaos: leases back after {:?}; slowest write meanwhile {slowest:?}",
                found.elapsed()
            );
        });
        for node in nodes {
            assert!(node.stop(), "a node stopped with an error");
        }
    }

    /// TC-CHAOS-010: every read of the disk of a range's leaseholder fails, and its data is in
    /// files, neither in the block cache (off) nor in the page cache (dropped). Every document
    /// stays readable through another node while the disk goes on failing, none is lost and
    /// none is wrong; the node's log proves that reads did fail.
    #[test]
    #[ignore = "needs Linux and a privileged container: scripts/chaos-linux.sh reads"]
    fn tc_chaos_010_a_range_outlives_the_failing_disk_of_its_leaseholder() {
        const DOCS: i64 = 1500;
        assert!(std::env::var_os("RGN_CHAOS_DISKS").is_some());
        let cluster = Cluster::new(&[
            "storage.block_cache_size=0",
            "storage.memtable_size=1048576",
        ]);
        let disks = Disks::new(&cluster, &NODES);
        let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
        let victim = runtime().block_on(async {
            let live: Vec<&Daemon> = nodes.iter().collect();
            let (_, channel, token) = leader(&cluster, &live).await;
            split_shop(&channel, &token, 1).await;
            // Random text: about 6 MiB in files, whatever the compression.
            let mut rng = Rng(7);
            for id in 1000..1000 + DOCS {
                let words: Vec<String> =
                    (0..256).map(|_| rng.below(u64::MAX).to_string()).collect();
                let mut d = Document::new();
                d.insert("_id", Value::Int64(id));
                d.insert("text", Value::String(words.concat()));
                let rdoc = rdoc::encode(&d).unwrap();
                let request = || {
                    let mut request = insert_into("shop", id, &token, None);
                    request.get_mut().documents = vec![pb::Document { rdoc: rdoc.clone() }];
                    request
                };
                assert!(insert_acknowledged_with(&channel, id, request).await);
            }
            let holder = *leaseholders(&cluster, live[0], &token)
                .await
                .last()
                .unwrap();
            let victim = holder.expect("a leaseholder");
            let other = live.iter().find(|n| n.id != victim).unwrap();
            let gateway = cluster.channel(other.grpc).await;
            disks.table(victim, |d| format!("flakey {d} 0 0 3600 1 error_reads"));
            std::fs::write("/proc/sys/vm/drop_caches", "3").unwrap();
            let begun = Instant::now();
            let mut errors: HashMap<String, u32> = HashMap::new();
            let mut slowest = Duration::ZERO;
            let mut unreadable = None;
            'docs: for id in (1000..1000 + DOCS).step_by(7) {
                let start = Instant::now();
                loop {
                    match try_found_in(&gateway, &token, "shop", id).await {
                        Ok(found) => {
                            assert!(found, "document {id} is gone");
                            break;
                        }
                        Err(e) => *errors.entry(e.message().to_owned()).or_default() += 1,
                    }
                    if start.elapsed() > Duration::from_secs(60) {
                        unreadable = Some(id);
                        break 'docs;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                slowest = slowest.max(start.elapsed());
            }
            eprintln!(
                "chaos: reads done after {:?}, slowest {slowest:?}, errors on the way {errors:?}",
                begun.elapsed()
            );
            disks.heal(victim);
            assert_eq!(
                unreadable, None,
                "unreadable for a minute, leaseholder {victim}"
            );
            victim
        });
        let at = nodes.iter().position(|n| n.id == victim).unwrap();
        let left = nodes[at].child.try_wait().unwrap();
        // The device's own error, not the ones of the failover.
        let failed: Vec<String> = node_log(&cluster, victim)
            .iter()
            .map(ToString::to_string)
            .filter(|l| l.contains("os error 5"))
            .collect();
        eprintln!(
            "chaos: node {victim} left: {left:?}; {} log lines name the device's error, first {:?}",
            failed.len(),
            failed.first()
        );
        assert!(!failed.is_empty(), "no read failed: the run proves nothing");
        for node in nodes {
            node.kill();
        }
    }

    /// TC-CHAOS-018 (FR-MDC-004, ADR-049; active-passive, DEC-058): the link between an XDC
    /// stream's source and target is cut for `RGN_CHAOS_SECS` (3600 for the scenario; default
    /// 60) while the source goes on: transactions of two inserts and updates of a few hot
    /// documents. Healed, the lag drains by itself and the target equals the source.
    #[test]
    #[ignore = "an hour for the scenario, see docs/testing/chaos-testing.md §7"]
    #[allow(clippy::too_many_lines)] // One scenario: follow, cut, heal, compare.
    fn tc_chaos_018_an_xdc_stream_catches_up_after_its_link_was_cut() {
        const HOT: i64 = 20;
        let cut_for = Duration::from_secs(env_u64("RGN_CHAOS_SECS", 60));
        let src = Cluster::with_nodes(1, &[]);
        let dst = Cluster::with_nodes(1, &["xdc.poll_interval_ms=200"]);
        let (s1, d1) = (src.start(1), dst.start(1));
        runtime().block_on(async {
            let (_, sch, stoken) = leader(&src, &[&s1]).await;
            let (_, dch, dtoken) = leader(&dst, &[&d1]).await;
            create_shop(&sch, &stoken).await;
            execute_retrying(&sch, &stoken, "CREATE COLLECTION shop.items").await;
            for id in 0..HOT {
                let insert = format!("INSERT INTO shop.items VALUE {{_id: {id}, v: 0}}");
                execute_retrying(&sch, &stoken, &insert).await;
            }
            let key = AdminServiceClient::new(sch.clone())
                .create_api_key(authed(
                    pb::CreateApiKeyRequest {
                        description: "xdc".into(),
                        roles: vec![pb::RoleGrant {
                            role: "root".into(),
                            resource: "cluster".into(),
                        }],
                        ..pb::CreateApiKeyRequest::default()
                    },
                    &stoken,
                ))
                .await
                .unwrap()
                .into_inner()
                .secret;
            let ca = std::fs::read_to_string(src.dir(1).join("certs").join("ca.crt")).unwrap();
            let (link, ports) = Links::bind(&[s1.grpc.port()]);
            let spec = pb::StreamSpec {
                name: "shop-dr".into(),
                source_addresses: vec![format!("localhost:{}", ports[0][0])],
                source_server_name: "localhost".into(),
                source_ca_pem: ca,
                source_api_key: key,
                source_database: "shop".into(),
                target_database: "shop".into(),
            };
            XdcServiceClient::new(dch.clone())
                .create_stream(authed(
                    pb::CreateStreamRequest { spec: Some(spec) },
                    &dtoken,
                ))
                .await
                .unwrap();
            let running = |s: &pb::StreamStatus| s.state == pb::StreamState::Running as i32;
            await_stream(&dch, &dtoken, "shop-dr", PATIENCE, running).await;

            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let writer = {
                let (ch, token, stop) = (sch.clone(), stoken.clone(), Arc::clone(&stop));
                tokio::spawn(async move {
                    let mut pairs = 0i64;
                    while !stop.load(Ordering::Relaxed) {
                        let mut txns = TransactionServiceClient::new(ch.clone());
                        let begin = authed(pb::BeginRequest::default(), &token);
                        let txn = txns.begin(begin).await.unwrap().into_inner().txn_id;
                        for id in [1000 + 2 * pairs, 1001 + 2 * pairs] {
                            let insert = insert_into("shop", id, &token, Some(&txn));
                            let mut documents = DocumentServiceClient::new(ch.clone());
                            documents.insert(insert).await.unwrap();
                        }
                        let commit = authed(pb::CommitRequest { txn_id: txn }, &token);
                        txns.commit(commit).await.unwrap();
                        pairs += 1;
                        let hot = pairs % HOT;
                        let update = format!("UPDATE shop.items SET v = {pairs} WHERE _id = {hot}");
                        execute_retrying(&ch, &token, &update).await;
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    pairs
                })
            };
            await_document(&dch, &dtoken, "shop", 1001).await;
            link.isolate(1, true);
            let cut = Instant::now();
            let all = "FROM shop.items SELECT count(*) AS n";
            tokio::time::sleep(Duration::from_secs(10).min(cut_for / 2)).await;
            let behind = single_count_retrying(&dch, &dtoken, all).await;
            while cut.elapsed() < cut_for {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let status = await_stream(&dch, &dtoken, "shop-dr", PATIENCE, |_| true).await;
                assert_ne!(status.state, pb::StreamState::Failed as i32, "{status:?}");
            }
            let still = single_count_retrying(&dch, &dtoken, all).await;
            assert_eq!(still, behind, "the link was not cut");
            link.isolate(1, false);
            let healed = Instant::now();
            // The source goes on while the target catches up; then it rests.
            tokio::time::sleep(Duration::from_secs(5)).await;
            stop.store(true, Ordering::Relaxed);
            let pairs = writer.await.unwrap();
            let patience = PATIENCE + cut_for;
            while single_count_retrying(&dch, &dtoken, all).await < HOT + 2 * pairs {
                assert!(healed.elapsed() < patience, "the target never caught up");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let drained = healed.elapsed();
            let low = |s: &pb::StreamStatus| running(s) && s.lag_seconds < 10.0;
            await_stream(&dch, &dtoken, "shop-dr", PATIENCE, low).await;
            eprintln!(
                "TC-CHAOS-018: cut {cut_for:?}, {pairs} transactions, {} documents behind, \
                 drained {drained:?} after the link was back",
                HOT + 2 * pairs - behind
            );
            assert_eq!(
                single_count_retrying(&sch, &stoken, all).await,
                HOT + 2 * pairs
            );
            assert_eq!(
                single_count_retrying(&dch, &dtoken, all).await,
                HOT + 2 * pairs
            );
            // The last update of each hot document, on both sides.
            for hot in 0..HOT {
                let last = (0..=pairs).rev().find(|p| p % HOT == hot).unwrap_or(0);
                let query = format!("FROM shop.items WHERE _id = {hot} SELECT v AS n");
                let start = Instant::now();
                while single_count_retrying(&dch, &dtoken, &query).await != last {
                    assert!(
                        start.elapsed() < PATIENCE,
                        "document {hot} is not at {last}"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                assert_eq!(single_count_retrying(&sch, &stoken, &query).await, last);
            }
        });
        assert!(s1.stop() && d1.stop(), "a node stopped with an error");
    }

    /// A cgroup per node, with `limit` bytes of memory and no swap. The test's own processes
    /// move to a child first: a cgroup with processes of its own cannot give out controllers.
    fn memory_cgroups(ids: &[u64], limit: u64) -> HashMap<u64, PathBuf> {
        let root = PathBuf::from("/sys/fs/cgroup");
        let init = root.join("init");
        if !init.exists() {
            std::fs::create_dir(&init).unwrap();
            let procs = std::fs::read_to_string(root.join("cgroup.procs")).unwrap();
            for pid in procs.lines() {
                // A process may have ended meanwhile.
                let _ = std::fs::write(init.join("cgroup.procs"), pid);
            }
            std::fs::write(root.join("cgroup.subtree_control"), "+memory").unwrap();
        }
        ids.iter()
            .map(|&id| {
                let at = root.join(format!("node{id}"));
                std::fs::create_dir_all(&at).unwrap();
                std::fs::write(at.join("memory.max"), limit.to_string()).unwrap();
                std::fs::write(at.join("memory.swap.max"), "0").unwrap();
                (id, at)
            })
            .collect()
    }

    /// The value of `key` in the cgroup file `file` (`memory.stat`, `memory.events`).
    fn cgroup_value(cgroup: &std::path::Path, file: &str, key: &str) -> u64 {
        std::fs::read_to_string(cgroup.join(file))
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.parse().ok())
            .unwrap_or_else(|| panic!("no {key} in {file}"))
    }

    /// A statement whose stream stops after one batch and leaves its cursor open.
    async fn open_cursor(channel: &Channel, token: &str, query: &str) -> Result<(), tonic::Status> {
        let request = pb::ExecuteRequest {
            database: "shop".into(),
            query: Some(pb::execute_request::Query::Rgql(query.into())),
            options: Some(pb::ExecOptions {
                batch_size: Some(1),
                max_batches: Some(1),
                ..pb::ExecOptions::default()
            }),
            ..pb::ExecuteRequest::default()
        };
        let mut stream = QueryServiceClient::new(channel.clone())
            .execute(authed(request, token))
            .await?
            .into_inner();
        while stream.message().await?.is_some() {}
        Ok(())
    }

    /// TC-CHAOS-019 (DEC-071): three nodes, each in a cgroup at 150 % of the sum of its bounds
    /// (DEC-072, PD-816: a node settles at 127 % of them, measured over 10 and 25 minutes)
    /// (block cache, memtables, stages of the running sorts, open cursors, Raft in flight),
    /// under large writes, sorts that spill, cursors left open, and cursors over sorted rows
    /// opened until the node refuses them (PD-814), for `RGN_CHAOS_SECS`. No
    /// node is killed for memory or leaves, and no acknowledged write is lost. The largest
    /// anonymous memory of each node is printed: what it needs.
    /// `RGN_CHAOS_MEMORY_MB` replaces the limit; `RGN_CHAOS_LOADS` chooses among `writes`,
    /// `sorts`, `cursors`, `sort-cursors`.
    #[test]
    #[ignore = "needs Linux and a privileged container: scripts/chaos-linux.sh memory"]
    #[allow(clippy::too_many_lines)] // One scenario: fill, press, check.
    fn tc_chaos_019_nodes_live_within_their_configured_memory() {
        const MIB: u64 = 1 << 20;
        const SORTS: u64 = 4;
        const CURSORS: u64 = 32;
        const PAD: usize = 16 << 10;
        /// Documents of `shop.sorted`: 48 MiB, one sort fits a stage, two do not.
        const SORTED: i64 = 3072;
        /// Clients that open cursors over sorted rows: as many sorts more at a time.
        const OPENERS: u64 = 4;
        // Cache 64, four memtables of 16, 100 per sorting stage, 1024 for the open cursors of a
        // principal (PD-053), 32 in flight to each of two followers.
        let bounds = 64 + 4 * 16 + (SORTS + OPENERS) * 100 + 1024 + 2 * 32;
        let limit = env_u64("RGN_CHAOS_MEMORY_MB", bounds * 3 / 2) * MIB;
        let press_for = Duration::from_secs(env_u64("RGN_CHAOS_SECS", 60));
        let loads = std::env::var("RGN_CHAOS_LOADS")
            .unwrap_or_else(|_| "writes,sorts,cursors,sort-cursors".into());
        let cluster = Cluster::new(&[
            "storage.block_cache_size=67108864",
            "storage.memtable_size=16777216",
            "raft.max_inflight_bytes=33554432",
        ]);
        let cgroups = memory_cgroups(&NODES, limit);
        let mut nodes: Vec<Daemon> = NODES
            .iter()
            .map(|&id| {
                let node = cluster.start(id);
                let procs = cgroups[&id].join("cgroup.procs");
                std::fs::write(procs, node.child.id().to_string()).unwrap();
                node
            })
            .collect();
        let peak: Arc<Mutex<HashMap<u64, u64>>> = Arc::default();
        runtime().block_on(async {
            let live: Vec<&Daemon> = nodes.iter().collect();
            let (_, channel, token) = leader(&cluster, &live).await;
            split_shop(&channel, &token, 3).await;
            execute_retrying(&channel, &token, "CREATE COLLECTION shop.sorted").await;
            for from in (0..SORTED).step_by(32) {
                let request = || {
                    let mut batch = padded_insert(from, &token, PAD);
                    batch.get_mut().collection = "sorted".into();
                    for id in from + 1..from + 32 {
                        let one = padded_insert(id, &token, PAD).into_inner();
                        batch.get_mut().documents.extend(one.documents);
                    }
                    batch
                };
                assert!(insert_acknowledged_with(&channel, from, request).await);
            }
            let mut channels = Vec::new();
            for node in &live {
                channels.push(cluster.channel(node.grpc).await);
            }
            let sampler = {
                let (cgroups, peak) = (cgroups.clone(), Arc::clone(&peak));
                tokio::spawn(async move {
                    loop {
                        for (&id, at) in &cgroups {
                            let anon = cgroup_value(at, "memory.stat", "anon") / MIB;
                            let mut peak = peak.lock().unwrap();
                            let top = peak.entry(id).or_default();
                            *top = anon.max(*top);
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                })
            };
            let end = Instant::now() + press_for;
            let refused: Arc<Mutex<HashMap<String, u32>>> = Arc::default();
            let done: Arc<Mutex<HashMap<&str, u32>>> = Arc::default();
            let mut tasks = tokio::task::JoinSet::new();
            let has = |load: &str| loads.split(',').any(|l| l == load);
            if has("writes") {
                for w in 0..4i64 {
                    let (channels, token) = (channels.clone(), token.clone());
                    tasks.spawn(async move {
                        let mut acked = Vec::new();
                        let mut id = 1_000_000 * (w + 1);
                        while Instant::now() < end {
                            let to = &channels[usize::try_from(id % 3).unwrap()];
                            let request = || padded_insert(id, &token, 256 << 10);
                            if insert_acknowledged_with(to, id, request).await {
                                acked.push(id);
                            }
                            id += 1;
                        }
                        acked
                    });
                }
            }
            // Every reader on node 1: the pools are per node, and its bounds are to be reached.
            let mut readers = |load: &'static str, count, query: &'static str, options: pb::ExecOptions| {
                for _ in 0..count {
                    let (to, token) = (channels[0].clone(), token.clone());
                    let (refused, options) = (Arc::clone(&refused), options.clone());
                    let done = Arc::clone(&done);
                    tasks.spawn(async move {
                        while Instant::now() < end {
                            let answer = if options.allow_disk_use {
                                let request = pb::ExecuteRequest {
                                    database: "shop".into(),
                                    query: Some(pb::execute_request::Query::Rgql(query.into())),
                                    options: Some(options.clone()),
                                    ..pb::ExecuteRequest::default()
                                };
                                async {
                                    // As the drivers: a batch of 4 MiB does not fit
                                    // the default.
                                    let mut stream = QueryServiceClient::new(to.clone())
                                        .max_decoding_message_size(64 << 20)
                                        .execute(authed(request, &token))
                                        .await?
                                        .into_inner();
                                    while stream.message().await?.is_some() {}
                                    Ok(())
                                }
                                .await
                            } else {
                                open_cursor(&to, &token, query).await
                            };
                            if let Err(e) = answer {
                                let what = format!("{:?}: {}", e.code(), e.message());
                                *refused.lock().unwrap().entry(what).or_default() += 1;
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                continue;
                            }
                            *done.lock().unwrap().entry(load).or_default() += 1;
                            if load == "cursors" {
                                // An open cursor lives 60 s (`txn.max_duration`).
                                tokio::time::sleep(Duration::from_secs(60)).await;
                            }
                        }
                        Vec::new()
                    });
                }
            };
            let spill = pb::ExecOptions {
                allow_disk_use: true,
                ..pb::ExecOptions::default()
            };
            let sort = "FROM shop.sorted ORDER BY pad";
            if has("sorts") {
                readers("sorts", SORTS, sort, spill);
            }
            if has("cursors") {
                readers("cursors", CURSORS, "FROM shop.sorted", pb::ExecOptions::default());
            }
            if has("sort-cursors") {
                readers("sort-cursors", OPENERS, sort, pb::ExecOptions::default());
            }
            let (mut acked, mut broken) = (Vec::new(), 0);
            while let Some(ids) = tasks.join_next().await {
                match ids {
                    Ok(ids) => acked.extend(ids),
                    Err(_) => broken += 1,
                }
            }
            sampler.abort();
            let peaks = peak.lock().unwrap().clone();
            eprintln!(
                "TC-CHAOS-019: limit {} MiB, bounds {bounds} MiB, loads {loads}; largest \
                 anonymous memory in MiB {peaks:?}; {} writes acknowledged, done {:?}; refused {:?}",
                limit / MIB,
                acked.len(),
                done.lock().unwrap(),
                refused.lock().unwrap()
            );
            for (id, at) in &cgroups {
                let kills = cgroup_value(at, "memory.events", "oom_kill");
                assert_eq!(kills, 0, "node {id} was killed for memory");
            }
            assert_eq!(broken, 0, "clients met an error they do not know");
            for id in acked {
                assert!(found_retrying(&channels[1], &token, id).await, "{id} lost");
            }
        });
        for node in &mut nodes {
            let left = node.child.try_wait().unwrap();
            assert_eq!(left, None, "node {} left", node.id);
        }
        for node in nodes {
            assert!(node.stop(), "a node stopped with an error");
        }
    }

    /// What a client link does (TC-CHAOS-020). A new `epoch` resets the connections open now.
    #[derive(Clone, Copy, Default)]
    struct LinkFault {
        epoch: u64,
        delay_ms: u64,
        /// The answers are dropped: the server did the work and the client never learns it. A
        /// reset has to follow, the TLS stream cannot go on.
        mute: bool,
    }

    /// A proxy between the drivers and the node at `target`, known once the node is up.
    async fn faulty_proxy(
        listener: tokio::net::TcpListener,
        target: watch::Receiver<Option<SocketAddr>>,
        fault: watch::Receiver<LinkFault>,
    ) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                continue;
            };
            let (target, mut fault) = (*target.borrow(), fault.clone());
            tokio::spawn(async move {
                let Some(target) = target else { return };
                let Ok(mut server) = tokio::net::TcpStream::connect(target).await else {
                    return;
                };
                let epoch = fault.borrow().epoch;
                let (mut up, mut down) = (vec![0; 64 << 10], vec![0; 64 << 10]);
                // One direction at a time: calls and answers of this test are small, neither
                // side ever waits for the other to read.
                loop {
                    let sent = tokio::select! {
                        _ = fault.wait_for(|f| f.epoch != epoch) => {
                            let _ = client.set_zero_linger();
                            return;
                        }
                        n = client.read(&mut up) => (n, true),
                        n = server.read(&mut down) => (n, false),
                    };
                    let (Ok(n @ 1..), upwards) = sent else { return };
                    let now = *fault.borrow();
                    tokio::time::sleep(Duration::from_millis(now.delay_ms)).await;
                    let written = if upwards {
                        server.write_all(&up[..n]).await
                    } else if now.mute {
                        Ok(())
                    } else {
                        client.write_all(&down[..n]).await
                    };
                    if written.is_err() {
                        return;
                    }
                }
            });
        }
    }

    /// TC-CHAOS-020 (AC-DRV-003, transactions.md §5): every driver of `RGN_CHAOS_DRIVERS` (a
    /// line each, `name|program|argument…`: `scripts/chaos-drivers.sh`) runs transactions over
    /// two ranges of three nodes for `RGN_CHAOS_SECS`, through links that are reset, slowed
    /// down or lose the answers; the nodes announce the links, so discovered nodes are behind
    /// them too. What a driver says of each transaction is what the data says: committed is
    /// all there, failed is not there at all, and nothing was applied twice.
    #[test]
    #[ignore = "needs the six drivers: scripts/chaos-drivers.sh"]
    #[allow(clippy::too_many_lines)] // One scenario: start, break the links, compare.
    fn tc_chaos_020_drivers_tell_the_truth_through_faulty_links() {
        const FAR: i64 = 1_000_000_000;
        let secs = env_u64("RGN_CHAOS_SECS", 60);
        let drivers = std::env::var("RGN_CHAOS_DRIVERS").expect("RGN_CHAOS_DRIVERS");
        let drivers: Vec<Vec<&str>> = drivers.lines().map(|l| l.split('|').collect()).collect();
        let cluster = Cluster::new(&[
            "rate_limit.auth_per_ip_per_min=0",
            "rate_limit.auth_per_user_per_min=0",
        ]);
        let runtime = runtime();
        let mut links = Vec::new();
        let mut nodes = Vec::new();
        for id in NODES {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let at = listener.local_addr().unwrap();
            let (target, target_rx) = watch::channel(None);
            let (fault, fault_rx) = watch::channel(LinkFault::default());
            runtime.spawn(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                faulty_proxy(listener, target_rx, fault_rx).await;
            });
            let advertise = format!("node.advertise={at}");
            nodes.push(Daemon::spawn(
                id,
                cluster.command(id, &["--set", &advertise]),
            ));
            links.push((at, target, fault));
        }
        for (node, (_, target, _)) in nodes.iter().zip(&links) {
            target.send_replace(Some(node.grpc));
        }
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (channel, token) = runtime.block_on(async {
            let (_, channel, token) = leader(&cluster, &live).await;
            create_shop(&channel, &token).await;
            execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
            request_split(&channel, &token, FAR).await;
            ranges_everywhere(&cluster, &live, &token, 2).await;
            for k in 1..=i64::try_from(drivers.len()).unwrap() {
                for w in 0..4 {
                    let id = k * 1_000_000 + w;
                    let insert = format!("INSERT INTO shop.items VALUE {{_id: {id}, n: 0}}");
                    execute_retrying(&channel, &token, &insert).await;
                }
            }
            (channel, token)
        });
        let escape = |s: &str| -> String {
            s.bytes()
                .map(|b| match b {
                    b if b.is_ascii_alphanumeric() => char::from(b).to_string(),
                    b => format!("%{b:02X}"),
                })
                .collect()
        };
        let hosts: Vec<String> = links.iter().map(|(at, ..)| at.to_string()).collect();
        let uri = format!(
            "rustegon://admin:{}@{}/shop?tlsCaFile={}&operationTimeoutMs=5000",
            escape(PASSWORD),
            hosts.join(","),
            escape(
                cluster
                    .dir(1)
                    .join("certs")
                    .join("ca.crt")
                    .to_str()
                    .unwrap()
            ),
        );
        let running: Vec<_> = (1i64..)
            .zip(&drivers)
            .map(|(k, line)| {
                let mut command = Command::new(line[1]);
                command
                    .args(&line[2..])
                    .env("RUSTEGON_URI", &uri)
                    .env("CHAOS_BASE", (k * 1_000_000).to_string())
                    .env("CHAOS_SECS", secs.to_string())
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let child = command.spawn().unwrap_or_else(|e| panic!("{line:?}: {e}"));
                std::thread::spawn(move || child.wait_with_output().unwrap())
            })
            .collect();
        // Broken until the drivers' time is over; a commit still open then finds the links well.
        let mut rng = Rng(env_u64("RGN_CHAOS_SEED", 1));
        let mut faults = [0u32; 3];
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            std::thread::sleep(Duration::from_millis(200 + rng.below(600)));
            let fault = &links[usize::try_from(rng.below(3)).unwrap()].2;
            let kind = usize::try_from(rng.below(3)).unwrap();
            faults[kind] += 1;
            let hold = match kind {
                0 => 0,
                1 => {
                    fault.send_modify(|f| f.mute = true);
                    200 + rng.below(1000)
                }
                _ => {
                    fault.send_modify(|f| f.delay_ms = 20 + rng.below(150));
                    2000
                }
            };
            std::thread::sleep(Duration::from_millis(hold));
            fault.send_modify(|f| {
                *f = LinkFault {
                    epoch: f.epoch + u64::from(kind != 2),
                    ..LinkFault::default()
                };
            });
        }
        eprintln!(
            "TC-CHAOS-020: {} resets, {} losses of the answers, {} slow links",
            faults[0], faults[1], faults[2]
        );
        let ended: Vec<_> = running.into_iter().map(|r| r.join().unwrap()).collect();
        let mut wrong = Vec::new();
        for ((k, line), out) in (1i64..).zip(&drivers).zip(ended) {
            let (name, base) = (line[0], k * 1_000_000);
            let said = String::from_utf8_lossy(&out.stdout).into_owned();
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
                wrong.push(format!("{name}: {}: {stderr}", out.status));
            }
            let (mut near, mut far, mut counted) = (HashSet::new(), HashSet::new(), 0);
            runtime.block_on(async {
                for (from, ids) in [(base, &mut near), (base + FAR, &mut far)] {
                    let to = from + 1_000_000;
                    let query = format!("FROM shop.items WHERE _id >= {from} AND _id < {to}");
                    let start = Instant::now();
                    let all = loop {
                        match try_rows(&channel, &token, &query).await {
                            Ok(all) => break all,
                            Err(e) if retryable(&e) && start.elapsed() < PATIENCE => {
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                            Err(e) => panic!("{query}: {e}"),
                        }
                    };
                    for d in all {
                        let Some(Value::Int64(id)) = d.get("_id") else {
                            panic!("{d:?}");
                        };
                        match d.get("n") {
                            Some(Value::Int64(n)) => counted += n,
                            _ => assert!(ids.insert(id % 1_000_000 + base)),
                        }
                    }
                }
            });
            if near != far {
                let halves: Vec<_> = near.symmetric_difference(&far).collect();
                wrong.push(format!("{name}: half applied: {halves:?}"));
            }
            if usize::try_from(counted).unwrap() != near.len() {
                let there = near.len();
                wrong.push(format!("{name}: {there} there, {counted} counted"));
            }
            let mut outcomes: HashMap<&str, u32> = HashMap::new();
            let mut reasons: HashMap<&str, u32> = HashMap::new();
            for said in said.lines() {
                let mut words = said.splitn(3, ' ');
                let (outcome, id) = (words.next().unwrap(), words.next().unwrap());
                let there = near.remove(&id.parse().unwrap());
                *outcomes.entry(outcome).or_default() += 1;
                if let Some(why) = words.next() {
                    *reasons.entry(why).or_default() += 1;
                }
                if (outcome == "committed" && !there) || (outcome == "failed" && there) {
                    wrong.push(format!("{name}: there: {there}, said: {said}"));
                }
            }
            if !near.is_empty() {
                wrong.push(format!("{name}: there and never told: {near:?}"));
            }
            if outcomes.get("committed").is_none_or(|n| *n < 10) {
                wrong.push(format!(
                    "{name}: hardly anything committed: the run proves nothing"
                ));
            }
            let mut reasons: Vec<_> = reasons.into_iter().collect();
            reasons.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
            reasons.truncate(5);
            eprintln!("TC-CHAOS-020: {name}: {outcomes:?}; {reasons:?}");
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        for node in nodes {
            assert!(node.stop(), "a node stopped with an error");
        }
    }

    /// Bad network (TC-CHAOS-008) on the last hop to the peer ports `ports`: 5 % of the packets
    /// lost, 25 ms ± 25 ms more each way. Client traffic on the same interface is untouched.
    fn degrade(ports: &[u16]) {
        let normal = "0 ".repeat(16);
        tool(
            "tc",
            &format!("qdisc add dev lo root handle 1: prio bands 4 priomap {normal}"),
        );
        tool(
            "tc",
            "qdisc add dev lo parent 1:4 handle 40: netem loss 5% delay 25ms 25ms",
        );
        for port in ports {
            for side in ["sport", "dport"] {
                let filter = format!("u32 match ip {side} {port} 0xffff flowid 1:4");
                tool(
                    "tc",
                    &format!("filter add dev lo parent 1: protocol ip {filter}"),
                );
            }
        }
    }

    /// One fault of `kind` on `victim`, healed before it returns (`disk-loss` is the caller's).
    /// Pauses, skews and losses need Linux and its tools (chaos-testing.md §6).
    #[allow(clippy::too_many_lines)] // One arm per fault.
    async fn inject(
        kind: &str,
        victim: u64,
        rng: &mut Rng,
        (links, disks): (&Links, &Disks),
        nodes: &mut Nodes,
    ) {
        let secs = |n| tokio::time::sleep(Duration::from_secs(n));
        let ids = nodes.ids();
        let hint = nodes.shared.leader_hint.load(Ordering::Relaxed);
        let victim = if kind.ends_with("-leader") && ids.contains(&hint) {
            hint
        } else {
            victim
        };
        // The nodes after `victim` in the ring: two of five, one of three.
        let position = ids.iter().position(|id| *id == victim).unwrap();
        let minority: Vec<u64> = (1..=(ids.len() - 1) / 2)
            .map(|d| ids[(position + d) % ids.len()])
            .collect();
        match kind {
            "kill" | "kill-leader" => {
                nodes.kill(victim);
                secs(10).await;
                nodes.start(victim);
            }
            "partition" => {
                links.isolate(victim, true);
                secs(20).await;
                links.isolate(victim, false);
            }
            "flap" => {
                for i in 0..5 {
                    links.isolate(victim, i % 2 == 0);
                    secs(2).await;
                }
                links.isolate(victim, false);
            }
            // TC-CHAOS-002: a minority on its own side.
            "majority" => {
                let across = |a, b| minority.contains(&a) != minority.contains(&b);
                links.set(true, across);
                secs(20).await;
                links.set(false, across);
            }
            // TC-CHAOS-003: the victim loses only the minority; the others reach everyone.
            "bridge" => {
                let between = |a, b| {
                    (a == victim && minority.contains(&b)) || (b == victim && minority.contains(&a))
                };
                links.set(true, between);
                secs(20).await;
                links.set(false, between);
            }
            // TC-CHAOS-005: longer than any lease, so the others take over meanwhile.
            "pause" | "pause-leader" => {
                let pid = nodes.running[&victim].child.id();
                tool("kill", &format!("-STOP {pid}"));
                secs(20).await;
                tool("kill", &format!("-CONT {pid}"));
            }
            // TC-CHAOS-006: within what the clock monitor lets live (80 % of 500 ms, less half a
            // round trip); both jumps, away and back, are part of it.
            "skew" => {
                let sign = if rng.below(2) == 0 { "+" } else { "-" };
                let file = nodes.cluster.clock_file(victim);
                std::fs::write(&file, format!("{sign}0.3")).unwrap();
                secs(20).await;
                std::fs::write(&file, "+0").unwrap();
            }
            "loss" | "loss-all" => {
                let port = |id: u64| nodes.cluster.peer_ports[usize::try_from(id - 1).unwrap()];
                let all: Vec<u16> = ids.iter().map(|id| port(*id)).collect();
                let one = [port(victim)];
                degrade(if kind == "loss" { &one } else { &all });
                secs(20).await;
                // Filters that match nothing would make a clean run out of no fault at all.
                let shown = Command::new("tc")
                    .args(["-s", "qdisc", "show", "dev", "lo"])
                    .output();
                let shown = String::from_utf8(shown.unwrap().stdout).unwrap();
                let netem = shown.split("qdisc netem").nth(1).unwrap();
                let dropped = netem
                    .split("dropped ")
                    .nth(1)
                    .and_then(|t| t.split(',').next());
                let dropped: u64 = dropped.unwrap().trim().parse().unwrap();
                eprintln!("chaos: {kind}: {dropped} packets dropped");
                assert!(dropped > 0, "{shown}");
                tool("tc", "qdisc del dev lo root");
            }
            disk => inject_disk(disk, victim, disks, nodes).await,
        }
    }

    /// The running daemons by node id, kept in step with `Shared::grpc`.
    struct Nodes {
        cluster: Arc<Cluster>,
        shared: Arc<Shared>,
        running: HashMap<u64, Daemon>,
        /// Node 1 initializes and the others join (M5); otherwise the static peer list.
        bootstrap: bool,
    }

    impl Nodes {
        fn start(&mut self, id: u64) {
            let flag = if id == 1 {
                "cluster.bootstrap=init"
            } else {
                "cluster.bootstrap=join"
            };
            let cmd = if self.bootstrap {
                self.cluster.command(id, &["--set", flag])
            } else {
                self.cluster.command(id, &[])
            };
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
                max_gap_end: AtomicU64::new(0),
                leader_hint: AtomicU64::new(0),
            });
            let mut nodes = Nodes {
                cluster: Arc::clone(&cluster),
                shared: Arc::clone(&shared),
                running: HashMap::new(),
                bootstrap: true,
            };
            let disks = Disks::new(&cluster, &NODES);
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
            let kinds = fault_kinds(&["kill", "kill-leader", "partition", "flap", "disk-loss"]);
            let mut spares: Vec<u64> = (4..=u64::try_from(cluster.ids.len()).unwrap()).collect();
            let mut faults: HashMap<&str, u32> = HashMap::new();
            while Instant::now() + interval < shared.deadline {
                tokio::time::sleep(interval).await;
                let ids = nodes.ids();
                let victim = ids[usize::try_from(rng.below(ids.len() as u64)).unwrap()];
                let usable: Vec<&str> = kinds
                    .iter()
                    .copied()
                    .filter(|k| *k != "disk-loss" || !spares.is_empty())
                    .collect();
                let kind = usable[usize::try_from(rng.below(usable.len() as u64)).unwrap()];
                eprintln!(
                    "chaos: {:>6.1} s {kind}, nodes {ids:?}",
                    start.elapsed().as_secs_f64()
                );
                *faults.entry(kind).or_default() += 1;
                match kind {
                    "disk-loss" => {
                        let spare = spares.remove(0);
                        nodes.kill(victim);
                        let token = shared.token.lock().unwrap().clone();
                        change_member(&cluster, &nodes.http(), &token, "DELETE", victim).await;
                        std::fs::remove_dir_all(cluster.dir(victim).join("data")).unwrap();
                        nodes.start(spare);
                        change_member(&cluster, &nodes.http(), &token, "PUT", spare).await;
                        eprintln!("chaos: node {victim} replaced by node {spare}");
                    }
                    kind => inject(kind, victim, &mut rng, (&links, &disks), &mut nodes).await,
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

    /// TC-CHAOS-007 (DEC-034): the clock of one node of three jumps 800 ms ahead, past the bound
    /// of 500 ms. The node finds itself out of bound and exits with an error; the others go on
    /// serving; with its clock right again it comes back and has every acknowledged write.
    #[test]
    #[ignore = "needs libfaketime: scripts/chaos-linux.sh clock"]
    fn tc_chaos_007_a_node_with_a_clock_beyond_the_bound_leaves_the_cluster() {
        assert!(std::env::var_os("RGN_CHAOS_FAKETIME").is_some());
        let cluster = Cluster::new(&[]);
        let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
        runtime().block_on(async {
            let live: Vec<&Daemon> = nodes.iter().collect();
            let (_, channel, token) = leader(&cluster, &live).await;
            create_shop(&channel, &token).await;
            execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
            let gateway = cluster.channel(nodes[0].grpc).await;
            let mut acknowledged = Vec::new();
            let mut id = 0;
            std::fs::write(cluster.clock_file(3), "+0.8").unwrap();
            let jumped = Instant::now();
            let status = loop {
                id += 1;
                if insert_acknowledged(&gateway, &token, id).await {
                    acknowledged.push(id);
                }
                if let Some(status) = nodes[2].child.try_wait().unwrap() {
                    break status;
                }
                assert!(
                    jumped.elapsed() < Duration::from_secs(30),
                    "node 3 is still up"
                );
            };
            let after = jumped.elapsed();
            eprintln!("TC-CHAOS-007: node 3 left {after:?} after the jump, {status}");
            assert!(
                !status.success(),
                "an exit without an error hides the reason"
            );
            // Two of three commit; the leases node 3 held move first.
            let left = Instant::now();
            while acknowledged.last() != Some(&id) || left.elapsed() < Duration::from_secs(10) {
                id += 1;
                if insert_acknowledged(&gateway, &token, id).await {
                    acknowledged.push(id);
                }
                assert!(
                    left.elapsed() < PATIENCE,
                    "the other two never served again"
                );
            }
            std::fs::write(cluster.clock_file(3), "+0").unwrap();
            nodes[2] = tokio::task::block_in_place(|| cluster.start(3));
            let back = cluster.channel(nodes[2].grpc).await;
            for id in acknowledged {
                assert!(found_retrying(&back, &token, id).await, "document {id}");
            }
        });
        for node in nodes {
            assert!(node.stop());
        }
    }

    /// Lists of the Elle run (`_id` 0..`LISTS`, field `l`) and registers (`_id` `REG_BASE`..,
    /// field `v`), with split points among both (`ELLE_SPLITS`).
    const LISTS: u64 = 8;
    const REGS: u64 = 8;
    const REG_BASE: u64 = 100;
    const ELLE_SPLITS: [i64; 4] = [2, 5, 100, 104];
    const ELLE_CLIENTS: u64 = 5;

    /// `statement` in transaction `txn`; `true` when it completed.
    async fn exec_in(channel: &Channel, token: &str, txn: &str, statement: String) -> bool {
        let mut request = authed(
            pb::ExecuteRequest {
                database: "shop".into(),
                query: Some(pb::execute_request::Query::Rgql(statement)),
                txn_id: Some(txn.to_owned()),
                ..pb::ExecuteRequest::default()
            },
            token,
        );
        request.set_timeout(CALL);
        let mut client = QueryServiceClient::new(channel.clone());
        let run = async {
            let mut stream = client.execute(request).await?.into_inner();
            while stream.message().await?.is_some() {}
            Ok::<_, tonic::Status>(())
        };
        matches!(tokio::time::timeout(CALL, run).await, Ok(Ok(())))
    }

    /// Document `key` read in transaction `txn`: `None` when the call failed.
    async fn get_in(
        channel: &Channel,
        token: &str,
        txn: &str,
        key: u64,
    ) -> Option<Option<Document>> {
        let mut request = authed(
            pb::GetRequest {
                database: "shop".into(),
                collection: "items".into(),
                id: Some(pb::Value {
                    rdoc_value: rdoc::encode_value(&int(key)).unwrap(),
                }),
                txn_id: Some(txn.to_owned()),
                ..pb::GetRequest::default()
            },
            token,
        );
        request.set_timeout(CALL);
        let mut client = DocumentServiceClient::new(channel.clone());
        let response = tokio::time::timeout(CALL, client.get(request))
            .await
            .ok()?
            .ok()?;
        Some(
            response
                .into_inner()
                .document
                .map(|d| rdoc::decode(&d.rdoc).unwrap()),
        )
    }

    /// Register `key` set to `value` in transaction `txn`; `true` when acknowledged.
    async fn upsert_in(channel: &Channel, token: &str, txn: &str, key: u64, value: u64) -> bool {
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
                txn_id: Some(txn.to_owned()),
                ..pb::UpsertRequest::default()
            },
            token,
        );
        request.set_timeout(CALL);
        let mut client = DocumentServiceClient::new(channel.clone());
        matches!(
            tokio::time::timeout(CALL, client.upsert(request)).await,
            Ok(Ok(_))
        )
    }

    fn as_u64(v: &Value) -> u64 {
        match v {
            Value::Int64(n) => u64::try_from(*n).unwrap(),
            other => panic!("not a counter value: {other:?}"),
        }
    }

    /// One Elle client: SERIALIZABLE transactions of one to four operations — appends to and
    /// reads of lists, writes and reads of registers, over keys on several ranges — through
    /// whichever node answers. A transaction that failed before its commit was sent never
    /// commits (`Fail`); one whose commit was not acknowledged is indeterminate (`Info`, its
    /// reads dropped).
    #[allow(clippy::too_many_lines)] // One transaction: begin, operations, outcome.
    async fn elle_client(cluster: Arc<Cluster>, shared: Arc<Shared>, seed: u64) {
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
            let mut txns = TransactionServiceClient::new(channel.clone());
            let mut begin = authed(
                pb::BeginRequest {
                    isolation: pb::AstIsolation::Serializable as i32,
                    ..pb::BeginRequest::default()
                },
                &token,
            );
            begin.set_timeout(CALL);
            let Ok(Ok(opened)) = tokio::time::timeout(CALL, txns.begin(begin)).await else {
                node = (node + 1) % n;
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            };
            let txn = opened.into_inner().txn_id;
            let start = shared.micros();
            let mut ops = Vec::new();
            let mut failed = false;
            for _ in 0..=rng.below(4) {
                let ok = match rng.below(4) {
                    0 => {
                        let (key, value) = (
                            rng.below(LISTS),
                            shared.next_value.fetch_add(1, Ordering::Relaxed),
                        );
                        ops.push(Op::append(key, value));
                        let statement =
                            format!("UPDATE shop.items PUSH l VALUE {value} WHERE _id = {key}");
                        exec_in(&channel, &token, &txn, statement).await
                    }
                    1 => {
                        let key = rng.below(LISTS);
                        match get_in(&channel, &token, &txn, key).await {
                            Some(Some(doc)) => {
                                let list: Vec<u64> = match doc.get("l") {
                                    Some(Value::Array(items)) => items.iter().map(as_u64).collect(),
                                    other => panic!("list {key} holds {other:?}"),
                                };
                                ops.push(Op::read_list(key, &list));
                                true
                            }
                            Some(None) => panic!("list {key} is missing"),
                            None => false,
                        }
                    }
                    2 => {
                        let (key, value) = (
                            REG_BASE + rng.below(REGS),
                            shared.next_value.fetch_add(1, Ordering::Relaxed),
                        );
                        ops.push(Op::write(key, value));
                        upsert_in(&channel, &token, &txn, key, value).await
                    }
                    _ => {
                        let key = REG_BASE + rng.below(REGS);
                        match get_in(&channel, &token, &txn, key).await {
                            Some(doc) => {
                                let value = match doc {
                                    None => RegisterRead::Nil,
                                    Some(d) => RegisterRead::Value(as_u64(d.get("v").unwrap())),
                                };
                                ops.push(Op::ReadRegister { key, value });
                                true
                            }
                            None => false,
                        }
                    }
                };
                if !ok {
                    failed = true;
                    break;
                }
            }
            let writes = |ops: &[Op]| -> Vec<Op> {
                ops.iter()
                    .filter(|op| matches!(op, Op::Append { .. } | Op::Write { .. }))
                    .cloned()
                    .collect()
            };
            if failed {
                // No commit was sent: it never commits (its intents are aborted when its
                // heartbeat stops, or now).
                let rollback = authed(pb::RollbackRequest { txn_id: txn }, &token);
                let _ = tokio::time::timeout(CALL, txns.rollback(rollback)).await;
                let id = shared.next_txn.fetch_add(1, Ordering::Relaxed);
                let t = Txn::new(id, Outcome::Fail, writes(&ops)).with_time(start, None);
                shared.history.lock().unwrap().push(t);
                node = (node + 1) % n;
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            let mut commit = authed(pb::CommitRequest { txn_id: txn }, &token);
            commit.set_timeout(CALL);
            let committed = matches!(
                tokio::time::timeout(CALL, txns.commit(commit)).await,
                Ok(Ok(_))
            );
            let end = shared.micros();
            let id = shared.next_txn.fetch_add(1, Ordering::Relaxed);
            let t = if committed {
                shared.acknowledged_write(end);
                Txn::new(id, Outcome::Ok, ops).with_time(start, Some(end))
            } else {
                // Any commit failure may still be a commit (outcome unknown): Info is sound.
                Txn::new(id, Outcome::Info, writes(&ops)).with_time(start, None)
            };
            shared.history.lock().unwrap().push(t);
            if !committed {
                node = (node + 1) % n;
            }
        }
    }

    /// AC-TXN-001, scoped substitute on one Windows host (**DEC-043**; m6-exit.md "Open
    /// points"): five `rustegond` processes (RF 3, the collection split on both its lists and
    /// its registers, so transactions span ranges led by different nodes), every peer link
    /// through a cuttable proxy, `ELLE_CLIENTS` clients running SERIALIZABLE list-append and
    /// rw-register transactions through any node, and a seeded nemesis injecting one fault every
    /// `RGN_CHAOS_INTERVAL_SECS` (default 15): kill a node and restart it 10 s later, isolate a
    /// node for 20 s, or flap that isolation. The Linux run of AC-TXN-001 (DEC-044,
    /// `scripts/chaos-linux.sh elle`) adds pauses, clock skew and bad links (`inject`). After `RGN_ELLE_SECS` (default 120;
    /// the exit run uses 3600) every fault is healed and the history must show no G0, G1 or G2
    /// anomaly at SERIALIZABLE (Elle); strict serializability is printed, not asserted.
    #[test]
    #[ignore = "long chaos run, owner only: see docs/testing/m6-exit.md (DEC-043)"]
    #[allow(clippy::too_many_lines)] // One run: setup, nemesis, checks.
    fn ac_txn_001_five_rustegond_nodes_elle_under_kills_and_partitions() {
        let secs = env_u64("RGN_ELLE_SECS", 120);
        let interval = Duration::from_secs(env_u64("RGN_CHAOS_INTERVAL_SECS", 15));
        let seed = env_u64("RGN_CHAOS_SEED", 1).max(1);
        eprintln!(
            "elle: {secs} s, a fault every {interval:?}, seed {seed}; start {:?} after the Unix epoch",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
        );
        let mut cluster = Cluster::with_nodes(
            5,
            &[
                "range.num_replicas=3",
                "range.auto_split=false",
                "range.auto_merge=false",
            ],
        );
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
                max_gap_end: AtomicU64::new(0),
                leader_hint: AtomicU64::new(0),
            });
            let mut nodes = Nodes {
                cluster: Arc::clone(&cluster),
                shared: Arc::clone(&shared),
                running: HashMap::new(),
                bootstrap: false,
            };
            let disks = Disks::new(&cluster, &cluster.ids);
            for id in 1..=5 {
                nodes.start(id);
            }
            let live: Vec<&Daemon> = nodes.running.values().collect();
            let (_, channel, token) = leader(&cluster, &live).await;
            drop(live);
            *shared.token.lock().unwrap() = token.clone();
            create_shop(&channel, &token).await;
            execute_retrying(&channel, &token, "CREATE COLLECTION shop.items").await;
            for key in 0..LISTS {
                execute_retrying(
                    &channel,
                    &token,
                    &format!("INSERT INTO shop.items VALUES {{_id: {key}, l: []}}"),
                )
                .await;
            }
            for at in ELLE_SPLITS {
                request_split(&channel, &token, at).await;
            }
            shared.last_write.store(shared.micros(), Ordering::Relaxed);
            let clients: Vec<_> = (0..ELLE_CLIENTS)
                .map(|c| {
                    let (cluster, shared) = (Arc::clone(&cluster), Arc::clone(&shared));
                    tokio::spawn(elle_client(cluster, shared, seed * 8 + c))
                })
                .collect();

            let mut rng = Rng(seed);
            let kinds = fault_kinds(&["kill", "partition", "flap"]);
            let mut faults: HashMap<&str, u32> = HashMap::new();
            while Instant::now() + interval < shared.deadline {
                tokio::time::sleep(interval).await;
                let ids = nodes.ids();
                let victim = ids[usize::try_from(rng.below(ids.len() as u64)).unwrap()];
                let kind = kinds[usize::try_from(rng.below(kinds.len() as u64)).unwrap()];
                eprintln!(
                    "elle: {:>7.1} s {kind} node {victim}",
                    start.elapsed().as_secs_f64()
                );
                *faults.entry(kind).or_default() += 1;
                inject(kind, victim, &mut rng, (&links, &disks), &mut nodes).await;
            }
            for client in clients {
                client.await.unwrap();
            }

            let history = History::new(std::mem::take(&mut *shared.history.lock().unwrap()));
            let count = |o: Outcome| history.txns.iter().filter(|t| t.outcome == o).count();
            let (ok, info, fail) = (
                count(Outcome::Ok),
                count(Outcome::Info),
                count(Outcome::Fail),
            );
            eprintln!(
                "elle: faults {faults:?}; transactions committed {ok}, indeterminate {info}, \
                 failed {fail}; longest gap between commits {:.1} s, ending {:.1} s after the start",
                Duration::from_micros(shared.max_gap.load(Ordering::Relaxed)).as_secs_f64(),
                Duration::from_micros(shared.max_gap_end.load(Ordering::Relaxed)).as_secs_f64()
            );
            assert!(ok > 0, "no progress");
            // Not vacuous: committed reads saw appended elements and written values.
            let committed = || {
                history
                    .txns
                    .iter()
                    .filter(|t| t.outcome == Outcome::Ok)
                    .flat_map(|t| &t.ops)
            };
            assert!(
                committed()
                    .any(|op| matches!(op, Op::ReadList { value: Some(l), .. } if !l.is_empty())),
                "no committed read saw an appended element"
            );
            assert!(
                committed().any(|op| matches!(
                    op,
                    Op::ReadRegister {
                        value: RegisterRead::Value(_),
                        ..
                    }
                )),
                "no committed read saw a written register"
            );
            let serializable = CheckOptions::new(ConsistencyModel::Serializable);
            let elle = checker::check(&history, &serializable).unwrap();
            assert!(
                elle.is_valid(),
                "Elle at SERIALIZABLE: {:?}",
                elle.forbidden
            );
            let strict = CheckOptions::new(ConsistencyModel::StrictSerializable);
            let strict = checker::check(&history, &strict).unwrap();
            eprintln!(
                "elle: SERIALIZABLE clean; strict serializability {}",
                if strict.is_valid() {
                    "clean".to_owned()
                } else {
                    format!("violated: {:?}", strict.forbidden)
                }
            );
            for (_, daemon) in nodes.running.drain() {
                let id = daemon.id;
                let clean = tokio::task::block_in_place(|| daemon.stop());
                assert!(clean, "node {id} stopped with an error");
            }
        });
    }
}

/// ADR-046 point 5 (PD-747, PD-683): gateways 2 and 3 cache `shop.items`' index `ix_t` as not
/// multikey (they ran queries through it); gateway 1 then inserts the first array value. The
/// insert marks the index multikey in its own transaction, drains every node and restarts, so
/// a range query through gateways 2 and 3 right after it counts the array document once (a
/// stale non-multikey plan would neither deduplicate it nor be exact).
#[test]
fn pd_747_index_made_multikey_through_one_gateway_is_planned_right_by_the_others() {
    let cluster = Cluster::new(&[]);
    let nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    runtime().block_on(async {
        let live: Vec<&Daemon> = nodes.iter().collect();
        let (_, _, token) = leader(&cluster, &live).await;
        let mut channels = Vec::new();
        for node in &live {
            channels.push(cluster.channel(node.grpc).await);
        }
        create_shop(&channels[0], &token).await;
        execute_retrying(&channels[0], &token, "CREATE COLLECTION shop.items").await;
        execute_retrying(&channels[0], &token, "CREATE INDEX ix_t ON shop.items (t)").await;
        // A split store: every call runs on the gateway it reaches, under that node's cache
        // (one range would forward each call whole to the leaseholder, PD-480).
        for at in [50, 100, 150] {
            request_split(&channels[0], &token, at).await;
        }
        ranges_at_least(&cluster, &live, &token, 4).await;
        for k in 0..200 {
            execute_retrying(
                &channels[0],
                &token,
                &format!("INSERT INTO shop.items VALUE {{_id: {k}, t: {k}}}"),
            )
            .await;
        }
        let range = "FROM shop.items WHERE t >= 1 AND t <= 7 SELECT count(*) AS n";
        for ch in &channels[1..] {
            assert_eq!(single_count(ch, &token, range).await.unwrap(), 7);
        }
        execute_retrying(
            &channels[0],
            &token,
            "INSERT INTO shop.items VALUE {_id: 1000, t: [1, 7]}",
        )
        .await;
        for (i, ch) in channels.iter().enumerate() {
            assert_eq!(
                single_count(ch, &token, range).await.unwrap(),
                8,
                "through gateway {}",
                i + 1
            );
        }
    });
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// ADR-046 point 4 (PD-747): with node 3 down, a schema change through node 1 cannot drain it,
/// so it waits until no transaction of node 3 could still act under the replaced descriptors
/// (the 10 s schema lease) and then succeeds; node 2, drained, sees the new collection at once.
#[test]
fn pd_747_schema_change_with_a_member_down_waits_the_lease_out() {
    let cluster = Cluster::new(&[]);
    let mut nodes: Vec<Daemon> = NODES.iter().map(|&id| cluster.start(id)).collect();
    let took = runtime().block_on(async {
        let (token, ch1) = {
            let live: Vec<&Daemon> = nodes.iter().collect();
            let (_, _, token) = leader(&cluster, &live).await;
            let ch1 = cluster.channel(nodes[0].grpc).await;
            create_shop(&ch1, &token).await;
            execute_retrying(&ch1, &token, "CREATE COLLECTION shop.items").await;
            (token, ch1)
        };
        nodes.remove(2).kill();
        let start = Instant::now();
        execute_retrying(&ch1, &token, "CREATE COLLECTION shop.more").await;
        let took = start.elapsed();
        let ch2 = cluster.channel(nodes[1].grpc).await;
        execute(&ch2, &token, "INSERT INTO shop.more VALUE {_id: 1}")
            .await
            .unwrap();
        took
    });
    eprintln!("PD-747: schema change with a member down took {took:?}");
    assert!(
        took >= Duration::from_secs(9),
        "no wait for the down member: {took:?}"
    );
    assert!(took < Duration::from_secs(30), "{took:?}");
    for node in nodes {
        let id = node.id;
        assert!(node.stop(), "node {id} stopped with an error");
    }
}

/// A channel to `addr` that connects at the first call: a node that is down answers the call
/// with a status instead of failing here.
fn lazy_channel(config: &Arc<rustegon_net::rustls::ClientConfig>, addr: SocketAddr) -> Channel {
    let config = Arc::clone(config);
    Endpoint::from_static("http://localhost").connect_with_connector_lazy(tower::service_fn(
        move |_| {
            let tls = TlsConnector::from(Arc::clone(&config));
            async move {
                let conn: Box<dyn Connection> = TokioNetwork.connect(addr).await?;
                let stream = tls
                    .connect(ServerName::try_from("localhost").unwrap(), conn)
                    .await?;
                let io: Box<dyn Connection> = Box::new(stream);
                Ok::<_, std::io::Error>(TokioIo::new(io))
            }
        },
    ))
}

/// The client of TC-ENG-005: inserts `shop2.items` documents with increasing ids through the
/// nodes of `up` in turn, as a driver would — a retryable error, an unknown commit outcome or
/// a node that went away sends the same insert to the next node (`AlreadyExists` on a retry is
/// the lost answer of a commit). Returns the acknowledged ids and every failure a driver would
/// have given to the application.
async fn upgrade_load(
    config: Arc<rustegon_net::rustls::ClientConfig>,
    up: Arc<Mutex<Vec<Option<SocketAddr>>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    token: String,
) -> (Vec<i64>, Vec<String>) {
    use tonic::Code;
    let (mut acked, mut failures, mut turn) = (Vec::new(), Vec::new(), 0usize);
    let mut id = 0i64;
    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
        id += 1;
        let started = Instant::now();
        loop {
            let nodes: Vec<SocketAddr> = up.lock().unwrap().iter().flatten().copied().collect();
            turn += 1;
            let channel = lazy_channel(&config, nodes[turn % nodes.len()]);
            let answer = tokio::time::timeout(
                Duration::from_secs(10),
                DocumentServiceClient::new(channel).insert(insert_into("shop2", id, &token, None)),
            )
            .await;
            match answer {
                Ok(Ok(_)) => break acked.push(id),
                Ok(Err(e)) if e.code() == Code::AlreadyExists => break acked.push(id),
                Ok(Err(e))
                    if retryable(&e)
                        || error_detail_of(&e).is_some_and(|d| d.code == 2006)
                        || matches!(
                            e.code(),
                            Code::Unavailable | Code::Unknown | Code::Cancelled
                        ) => {}
                Ok(Err(e)) => break failures.push(format!("insert {id}: {e}")),
                // No answer in 10 s: the node went away with the request.
                Err(_) => {}
            }
            if started.elapsed() > PATIENCE {
                break failures.push(format!("insert {id}: still retried after {PATIENCE:?}"));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (acked, failures)
}

/// `rustegon cluster <args>` through `node` as `admin`: exit success and stdout + stderr.
fn cli_cluster(cluster: &Cluster, node: &Daemon, args: &[&str]) -> (bool, String) {
    let mut cmd = Command::new(rustegon_cli());
    for (k, _) in std::env::vars_os() {
        let k = k.to_string_lossy().into_owned();
        if k.starts_with("RUSTEGON_") {
            cmd.env_remove(k);
        }
    }
    let output = cmd
        .args(["cluster", "--host", "127.0.0.1", "--port"])
        .arg(node.grpc.port().to_string())
        .arg("--http-port")
        .arg(node.http.port().to_string())
        .arg("--ca")
        .arg(cluster.dir(1).join("certs").join("ca.crt"))
        .args(["--user", "admin", "--password-file"])
        .arg(&cluster.password_file)
        .args(args)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

/// TC-ENG-005 and TC-ENG-006 (FR-OPS-004, AC-OPS-004; PD-777, PD-778; database-engine.md
/// §8.1): five `rustegond` on version N under a write load. **Upgrade**: each node in turn is
/// drained, stopped, started claiming N+1 (`upgrade.dev_binary_version`) and awaited with
/// `rustegon cluster wait-healthy`; the cluster version stays N and a finalization is refused
/// while a node is on N. **Rollback before the finalization**: every node goes back to N, the
/// cluster serves. **Finalization**: every node on N+1 again, `POST
/// /cluster/version/finalize`. Through all of it the client gets no error a driver would not
/// retry, and every acknowledged document is read afterwards. **After it**: node 1 on N is
/// refused by its marker before it opens anything, and, with the marker removed (a node that
/// was down during the finalization), by its node version transaction: it stops by itself with
/// `RGN-5007`.
#[test]
#[allow(clippy::too_many_lines)]
fn tc_eng_005_006_rolling_upgrade_of_five_nodes_under_load_rollback_and_finalization() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let cluster = Cluster::with_nodes(5, &["upgrade.auto_finalize_after_secs=0"]);
    let mut fields = env!("CARGO_PKG_VERSION")
        .split('.')
        .map(|f| f.parse::<u16>().unwrap());
    let (major, minor) = (fields.next().unwrap(), fields.next().unwrap());
    let (old, new) = (format!("{major}.{minor}"), format!("{major}.{}", minor + 1));
    let claim = format!("upgrade.dev_binary_version={new}");
    let start_as = |id: u64, upgraded: bool| {
        let extra: &[&str] = if upgraded { &["--set", &claim] } else { &[] };
        Daemon::spawn(id, cluster.command(id, extra))
    };
    let mut nodes: Vec<Option<Daemon>> = (1..=5).map(|id| Some(cluster.start(id))).collect();
    let rt = runtime();
    let token = rt.block_on(async {
        let live: Vec<&Daemon> = nodes.iter().flatten().collect();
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
        token
    });
    let up = Arc::new(Mutex::new(
        nodes
            .iter()
            .map(|n| n.as_ref().map(|d| d.grpc))
            .collect::<Vec<_>>(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let load = rt.spawn(upgrade_load(
        cluster.client_config(),
        Arc::clone(&up),
        Arc::clone(&stop),
        token.clone(),
    ));
    let version_on = |node: &Daemon| {
        let (status, body) = rt.block_on(rest_json(
            &cluster,
            node.http,
            &token,
            "GET",
            "/api/v1/cluster/version",
            None,
        ));
        assert_eq!(status, 200, "{body}");
        body
    };
    // Stops node `id` and starts it claiming N+1 (or N), then waits for a healthy cluster.
    let restart = |nodes: &mut Vec<Option<Daemon>>, id: u64, upgraded: bool, drain: bool| {
        let i = usize::try_from(id - 1).unwrap();
        if drain {
            let gateway = nodes[(i + 1) % 5].as_ref().unwrap();
            rt.block_on(async {
                let (status, body) = rest_json(
                    &cluster,
                    gateway.http,
                    &token,
                    "POST",
                    &format!("/api/v1/cluster/nodes/{id}/drain"),
                    None,
                )
                .await;
                assert_eq!(status, 200, "{body}");
                // Its leases leave within the minute TC-OPS-007 gives a drain.
                let start = Instant::now();
                while leaseholders(&cluster, gateway, &token)
                    .await
                    .contains(&Some(id))
                {
                    assert!(
                        start.elapsed() < Duration::from_secs(60),
                        "node {id} still holds a lease 60 s after its drain"
                    );
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            });
        }
        up.lock().unwrap()[i] = None;
        assert!(nodes[i].take().unwrap().stop(), "node {id} failed to stop");
        let node = start_as(id, upgraded);
        up.lock().unwrap()[i] = Some(node.grpc);
        let (healthy, text) =
            cli_cluster(&cluster, &node, &["wait-healthy", "--timeout-secs", "120"]);
        assert!(healthy, "after node {id} restarted: {text}");
        // A node publishes its version in the background: healthy does not mean published.
        let runs = if upgraded { &new } else { &old };
        let start = Instant::now();
        loop {
            let version = version_on(&node);
            let published = version["nodes"].as_array().unwrap().iter();
            if published
                .filter(|n| n["nodeId"] == id)
                .any(|n| n["version"] == runs.as_str())
            {
                break;
            }
            assert!(
                start.elapsed() < PATIENCE,
                "node {id} never published {runs}: {version}"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
        nodes[i] = Some(node);
    };

    // TC-ENG-005: the rolling upgrade.
    for id in 1..=5 {
        restart(&mut nodes, id, true, true);
        let node = nodes[usize::try_from(id - 1).unwrap()].as_ref().unwrap();
        let version = version_on(node);
        assert_eq!(version["clusterVersion"], old.as_str(), "{version}");
        assert_eq!(version["binaryVersion"], new.as_str(), "{version}");
        if id == 2 {
            let (status, body) = rt.block_on(rest_json(
                &cluster,
                node.http,
                &token,
                "POST",
                "/api/v1/cluster/version/finalize",
                None,
            ));
            assert_eq!(status, 412, "{body}");
            assert_eq!(body["error"]["details"]["blocked_by"], "3,4,5", "{body}");
        }
    }
    let version = version_on(nodes[0].as_ref().unwrap());
    assert_eq!(version["finalizable"], true, "{version}");

    // TC-ENG-006: every node back on N before the finalization; the load goes on.
    for id in 1..=5 {
        restart(&mut nodes, id, false, false);
    }
    let version = version_on(nodes[4].as_ref().unwrap());
    assert_eq!(version["clusterVersion"], old.as_str(), "{version}");
    assert_eq!(version["finalizable"], false, "{version}");
    assert!(
        version["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["version"] == old.as_str()),
        "{version}"
    );

    // Forward again, and the finalization.
    for id in 1..=5 {
        restart(&mut nodes, id, true, false);
    }
    let (finalized, text) =
        cli_cluster(&cluster, nodes[4].as_ref().unwrap(), &["finalize-upgrade"]);
    assert!(finalized, "{text}");
    let version = version_on(nodes[2].as_ref().unwrap());
    assert_eq!(version["clusterVersion"], new.as_str(), "{version}");

    stop.store(true, Ordering::SeqCst);
    let (acked, failures) = rt.block_on(load).unwrap();
    assert!(
        failures.is_empty(),
        "{} failures: {failures:?}",
        failures.len()
    );
    assert!(
        acked.len() > 100,
        "only {} inserts acknowledged",
        acked.len()
    );
    rt.block_on(async {
        let channel = cluster.channel(nodes[1].as_ref().unwrap().grpc).await;
        for &id in &acked {
            let start = Instant::now();
            loop {
                match try_found_in(&channel, &token, "shop2", id).await {
                    Ok(found) => break assert!(found, "acknowledged document {id} is lost"),
                    Err(e) => assert!(start.elapsed() < PATIENCE, "read of {id}: {e}"),
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    });

    // After the finalization: node 1 learns the new version (its marker), then N is refused.
    let marker = cluster.dir(1).join("data").join("cluster-version");
    let start = Instant::now();
    while std::fs::read_to_string(&marker).ok() != Some(format!("{new}\n")) {
        assert!(start.elapsed() < PATIENCE, "node 1 never recorded {new}");
        std::thread::sleep(Duration::from_millis(250));
    }
    up.lock().unwrap()[0] = None;
    assert!(nodes[0].take().unwrap().stop());
    let refused = cluster.command(1, &[]).output().unwrap();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("RGN-5007"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        format!("{new}\n")
    );
    // A node that was down during the finalization has no such marker: it starts, and its
    // node version transaction stops it.
    std::fs::remove_file(&marker).unwrap();
    let mut stale = cluster
        .command(1, &[])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(status) = stale.try_wait().unwrap() {
            break status;
        }
        assert!(
            start.elapsed() < START_TIMEOUT + STOP_TIMEOUT,
            "the node on {old} is still running"
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    let mut stderr = String::new();
    stale
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("RGN-5007"), "{stderr}");
    // The upgraded binary takes the node back.
    let node = start_as(1, true);
    let (healthy, text) = cli_cluster(&cluster, &node, &["wait-healthy", "--timeout-secs", "120"]);
    assert!(healthy, "{text}");
    nodes[0] = Some(node);
    for node in nodes.into_iter().flatten() {
        assert!(node.stop(), "a node failed to stop");
    }
}
