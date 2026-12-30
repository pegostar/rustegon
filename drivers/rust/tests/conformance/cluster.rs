// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The driver in front of three real nodes (rust-driver.md §3, DEC-066, AC-DRV-003).
//!
//! The collection is split first: with one range every call is forwarded to its leaseholder, so
//! any choice of node works and the tests would prove nothing.

use std::{
    io::{BufRead as _, BufReader},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use rustegon::{Client, Credential, Filter, Settings, TlsSettings, TransactionOptions, Value, doc};

use crate::fixture::{command, exe, find_binaries, nodes_dir, random_password, skip_or_fail};

const NODES: usize = 3;
/// Elections, the first administrator and the split.
const PATIENCE: Duration = Duration::from_secs(120);

struct Node {
    child: Child,
    // Closed by dropping it: `--stop-on-stdin-eof` then stops the node with this process.
    _stdin: ChildStdin,
    grpc: String,
}

/// Three nodes under one CA; killed, and their files removed, on drop.
struct Cluster {
    root: PathBuf,
    password: String,
    nodes: Vec<Node>,
}

/// `n` peer ports, free now and below the ephemeral ranges, where no other `bind(:0)` lands.
fn peer_ports(n: usize) -> Vec<u16> {
    let mut held = Vec::new();
    // The clusters of one process start side by side: each looks from a place of its own.
    static CLUSTERS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let nth = CLUSTERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut at = (std::process::id().wrapping_mul(7919) % 8_000 + nth * 500) % 8_000;
    while held.len() < n {
        at = (at + 1) % 8_000;
        let port = u16::try_from(11_000 + at).unwrap();
        if let Ok(l) = TcpListener::bind(("127.0.0.1", port)) {
            held.push((port, l));
        }
    }
    held.into_iter().map(|(p, _)| p).collect()
}

impl Cluster {
    fn start(bin_dir: &Path) -> Self {
        let mut tag = [0u8; 6];
        getrandom::fill(&mut tag).unwrap();
        let root = nodes_dir().join(rustegon::codec::to_hex(&tag));
        std::fs::create_dir_all(&root).unwrap();
        let mut cluster = Self {
            password: random_password(),
            nodes: Vec::new(),
            root,
        };
        std::fs::write(cluster.root.join("admin.pw"), &cluster.password).unwrap();
        let cert = |args: &[&str], dirs: &[(&str, PathBuf)]| {
            let mut c = command(&bin_dir.join(exe("rustegon")));
            c.arg("cert").args(args);
            for (flag, dir) in dirs {
                c.arg(flag).arg(dir);
            }
            let out = c.output().unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
        };
        let ca = cluster.root.join("ca");
        cert(&["create-ca"], &[("--out", ca.clone())]);
        for id in 1..=NODES {
            cert(
                &[
                    "create-node",
                    "--host",
                    "127.0.0.1",
                    "--name",
                    &format!("node{id}"),
                ],
                &[
                    ("--ca", ca.clone()),
                    ("--out", cluster.root.join(format!("certs{id}"))),
                ],
            );
        }
        // Peer ports, then client ports: a node announces its client address (DEC-067).
        let ports = peer_ports(2 * NODES);
        // All at once: a node is ready only when it serves, which takes a quorum.
        let started: Vec<_> = (1..=NODES)
            .map(|id| cluster.spawn(bin_dir, id, &ports))
            .collect();
        for (child, stdin, ready) in started {
            let grpc = ready.recv_timeout(PATIENCE).expect("node ready");
            cluster.nodes.push(Node {
                child,
                _stdin: stdin,
                grpc,
            });
        }
        cluster
    }

    fn spawn(
        &self,
        bin_dir: &Path,
        id: usize,
        ports: &[u16],
    ) -> (Child, ChildStdin, mpsc::Receiver<String>) {
        let peers: Vec<String> = (1..=NODES)
            .filter(|other| *other != id)
            .map(|other| format!("{other}=node{other}@127.0.0.1:{}", ports[other - 1]))
            .collect();
        let mut c = command(&bin_dir.join(exe("rustegond")));
        c.arg("--stop-on-stdin-eof")
            .arg("--admin-password-file")
            .arg(self.root.join("admin.pw"));
        for s in [
            format!(
                "node.data_dir={}",
                self.root.join(format!("n{id}")).display()
            ),
            format!(
                "security.certs_dir={}",
                self.root.join(format!("certs{id}")).display()
            ),
            "security.tls=true".into(),
            "log.stderr=false".into(),
            format!("listen.grpc=127.0.0.1:{}", ports[NODES + id - 1]),
            format!("node.advertise=127.0.0.1:{}", ports[NODES + id - 1]),
            "listen.http=127.0.0.1:0".into(),
            "auth.scram_iterations=100000".into(),
            // Logins are tried until the first administrator exists.
            "lockout.enabled=false".into(),
            "rate_limit.auth_per_ip_per_min=0".into(),
            "rate_limit.auth_per_user_per_min=0".into(),
            "cluster.enabled=true".into(),
            format!("cluster.node_id={id}"),
            format!("cluster.listen=127.0.0.1:{}", ports[id - 1]),
            format!("cluster.peers={}", peers.join(",")),
        ] {
            c.arg("--set").arg(s);
        }
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if let Some(rest) = line.strip_prefix("rustegond ready ")
                    && let Some(grpc) = rest.split(' ').find_map(|kv| kv.strip_prefix("grpc="))
                {
                    let _ = tx.send(grpc.to_owned());
                }
            }
        });
        (child, stdin, rx)
    }

    fn endpoints(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.grpc.clone()).collect()
    }

    /// A client of the nodes at `endpoints` only.
    fn client(&self, endpoints: Vec<String>) -> Client {
        self.client_with(endpoints, false)
    }

    fn client_with(&self, endpoints: Vec<String>, discover: bool) -> Client {
        Client::new(
            Settings::builder()
                .endpoints(endpoints)
                .tls(TlsSettings {
                    enabled: true,
                    ca_file: Some(self.root.join("ca").join("ca.crt")),
                    ..TlsSettings::default()
                })
                .credential(Credential::scram("admin", self.password.clone()))
                .default_database("shop")
                .discover_topology(discover)
                .build()
                .unwrap(),
        )
        .unwrap()
    }

    fn kill(&mut self, node: usize) {
        let _ = self.nodes[node].child.kill();
        let _ = self.nodes[node].child.wait();
    }

    /// Waits until both nodes left know the new leaders. The driver is
    /// under test, not the failover.
    async fn serves_without_the_first(&self, endpoints: &[String]) {
        for live in &endpoints[1..] {
            let c = self.client(vec![live.clone()]);
            let items = c.database("shop").collection("items");
            let mut in_a_row = 0;
            until("the cluster to serve without node 1", async || {
                let low = items.find(Filter::eq("_id", 1i64)).to_list().await;
                let high = items.find(Filter::eq("_id", 101i64)).to_list().await;
                in_a_row = if low.is_ok() && high.is_ok() {
                    in_a_row + 1
                } else {
                    0
                };
                in_a_row >= 10
            })
            .await;
        }
    }

    /// `shop.items` with documents 0..200 on two ranges, and every node knowing both: from then
    /// on each runs the calls it gets.
    async fn split_shop(&self) {
        let c = self.client(vec![self.nodes[0].grpc.clone()]);
        let db = c.database("shop");
        until("the first administrator and the database", async || {
            c.create_database("shop").if_not_exists(true).await.is_ok()
        })
        .await;
        until("the collection", async || {
            db.create_collection("items")
                .if_not_exists(true)
                .await
                .is_ok()
        })
        .await;
        let docs = (0..200i64)
            .map(|i| doc! { "_id" => i, "n" => 0i64 })
            .collect();
        db.collection("items").insert_many(docs).await.unwrap();
        until("the split", async || {
            db.query("ALTER COLLECTION items SPLIT AT (100)", doc! {})
                .await
                .is_ok()
        })
        .await;
        for (i, node) in self.nodes.iter().enumerate() {
            let id = i64::try_from(i + 1).unwrap();
            let c = self.client(vec![node.grpc.clone()]);
            until("every node to run its own transactions", async || {
                let Ok(txn) = c.begin_transaction(TransactionOptions::default()).await else {
                    return false;
                };
                let listed = c.database("shop").query("SHOW TRANSACTIONS", doc! {}).await;
                let mut here = false;
                if let Ok(mut rows) = listed {
                    let rows = rows.to_list().await.unwrap_or_default();
                    here = rows
                        .iter()
                        .any(|r| r.get("node") == Some(&Value::Int64(id)));
                }
                let _ = txn.rollback().await;
                here
            })
            .await;
        }
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for n in 0..self.nodes.len() {
            self.kill(n);
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let end = Instant::now() + PATIENCE;
    while !done().await {
        assert!(Instant::now() < end, "gave up waiting for {what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// TC-DRV-RS-036 (DEC-066): with three endpoints a transaction and a cursor stay on the node
/// that opened them, whichever it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc_drv_rs_036_transactions_and_cursors_stay_on_their_node() {
    let dir = match find_binaries() {
        Ok(d) => d,
        Err(r) => return skip_or_fail(&r),
    };
    let cluster = Cluster::start(&dir);
    cluster.split_shop().await;
    let c = cluster.client(cluster.endpoints());
    let items = c.database("shop").collection("items");
    let mut failures = Vec::new();
    // Several rounds: each opens on a node of the driver's choice.
    for round in 0..6i64 {
        match items.find(Filter::empty()).batch_size(20).to_list().await {
            Ok(docs) => assert_eq!(docs.len(), 200),
            Err(e) => failures.push(format!("cursor, round {round}: {e}")),
        }
        let write = async {
            let txn = c.begin_transaction(TransactionOptions::default()).await?;
            let inside = txn.collection("shop.items");
            // One document on each side of the split, then read back in the transaction.
            for id in [round, 100 + round] {
                inside
                    .update_one(
                        Filter::eq("_id", id),
                        rustegon::Update::new().inc("n", 1i64),
                    )
                    .await?;
                inside.find(Filter::eq("_id", id)).to_list().await?;
            }
            txn.commit().await
        };
        if let Err(e) = write.await {
            failures.push(format!("transaction, round {round}: {e}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// TC-DRV-RS-037 (AC-DRV-003): the first endpoint being down stops neither the login nor the
/// calls after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc_drv_rs_037_a_dead_node_is_left_aside() {
    let dir = match find_binaries() {
        Ok(d) => d,
        Err(r) => return skip_or_fail(&r),
    };
    let mut cluster = Cluster::start(&dir);
    cluster.split_shop().await;
    let endpoints = cluster.endpoints();
    cluster.kill(0);
    cluster.serves_without_the_first(&endpoints).await;
    let c = cluster.client(endpoints);
    c.connect().await.expect("login through a live node");
    let items = c.database("shop").collection("items");
    let mut failures = Vec::new();
    for i in 0..60i64 {
        if let Err(e) = items.find(Filter::eq("_id", i)).to_list().await {
            failures.push(format!("read {i}: {e}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// TC-DRV-RS-038 (DEC-067): a client that knows one node learns the others from it, and goes on
/// when that one dies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc_drv_rs_038_a_client_of_one_node_finds_the_others() {
    let dir = match find_binaries() {
        Ok(d) => d,
        Err(r) => return skip_or_fail(&r),
    };
    let mut cluster = Cluster::start(&dir);
    cluster.split_shop().await;
    let endpoints = cluster.endpoints();
    let seed = cluster.client(vec![endpoints[0].clone()]);
    until("node 1 to announce every node", async || {
        let info = seed.server_info().await;
        info.is_ok_and(|i| i.node_addresses.len() == NODES)
    })
    .await;
    let alone = cluster.client(vec![endpoints[0].clone()]);
    let finds = cluster.client_with(vec![endpoints[0].clone()], true);
    alone.connect().await.unwrap();
    finds.connect().await.unwrap();
    cluster.kill(0);
    cluster.serves_without_the_first(&endpoints).await;
    for id in [1i64, 101] {
        let read = |c: &Client| c.database("shop").collection("items");
        let by_id = || Filter::eq("_id", id);
        let found = read(&finds).find(by_id()).to_list().await.unwrap();
        assert_eq!(found.len(), 1);
        assert!(read(&alone).find(by_id()).to_list().await.is_err());
    }
}
