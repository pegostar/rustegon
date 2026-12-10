// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! R1 single-node soak runner (PD-157, DEC-021).
//!
//! Initializes a fresh node with `rustegon init`, starts `rustegond`, drives a fixed-rate mixed
//! workload through this driver, samples the server's RSS and data-directory size, then kills
//! the server hard, restarts it and checks the invariants. The run is cut into 24 equal windows
//! (1 h each for a 24 h run, a few seconds for a trial run) and judged against PD-157.
//!
//! ```text
//! cargo run --release --example soak -- --bin-dir ../../target/release --duration 24h \
//!     --out ../../bench/results/2026-11-21-soak-24h-dev-win11-x64.json
//! ```
//! Exit code 0 = PASS, 1 = FAIL, 2 = the run itself could not be carried out.

use std::{
    error::Error,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rustegon::{Client, Filter, IndexKeys, Projection, TransactionOptions, Update, Value, doc};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
};

type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

const WINDOWS: usize = 24;
const ACCOUNTS: i64 = 1_000;
const START_BALANCE: i64 = 1_000;

struct Args {
    bin_dir: PathBuf,
    work_dir: PathBuf,
    duration: Duration,
    rate: u32,
    workers: u32,
    keys: i64,
    /// `gc.ttl_secs` of the node (PD-232); the disk check starts once that much history exists.
    gc_ttl: Duration,
    /// Extra `--set key=value` overrides for the node, e.g. `storage.block_cache_size` for
    /// the PD-233 comparison run; recorded in the report.
    sets: Vec<String>,
    out: Option<PathBuf>,
}

fn parse_duration(s: &str) -> Res<Duration> {
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse()?;
    let secs = match unit {
        "" | "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        _ => return Err(format!("bad duration {s}").into()),
    };
    Ok(Duration::from_secs(secs))
}

fn parse_args() -> Res<Args> {
    let mut a = Args {
        bin_dir: PathBuf::from("../../target/release"),
        work_dir: std::env::temp_dir().join("rustegon-soak"),
        duration: Duration::from_hours(24),
        rate: 400,
        workers: 16,
        keys: 100_000,
        gc_ttl: Duration::from_hours(4),
        sets: Vec::new(),
        out: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--bin-dir" => a.bin_dir = v.into(),
            "--work-dir" => a.work_dir = v.into(),
            "--duration" => a.duration = parse_duration(&v)?,
            "--rate" => a.rate = v.parse()?,
            "--workers" => a.workers = v.parse()?,
            "--keys" => a.keys = v.parse()?,
            "--gc-ttl" => a.gc_ttl = parse_duration(&v)?,
            "--set" => a.sets.push(v),
            "--out" => a.out = Some(v.into()),
            _ => return Err(format!("unknown flag {flag}").into()),
        }
    }
    if a.keys % i64::from(a.workers) != 0 {
        return Err("--keys must be a multiple of --workers (each worker owns its keys)".into());
    }
    Ok(a)
}

/// xorshift64*: workload choices only, no security use.
struct Rng(u64);
impl Rng {
    fn new() -> Res<Self> {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b)?;
        Ok(Self(u64::from_le_bytes(b) | 1))
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn below_i64(&mut self, n: i64) -> i64 {
        // n is a small positive constant or count: both conversions are lossless.
        i64::try_from(self.below(u64::try_from(n).unwrap_or(1))).unwrap_or(0)
    }
    fn payload(&mut self) -> Value {
        let data = (0..128).flat_map(|_| self.next().to_le_bytes()).collect();
        Value::Binary { subtype: 0, data }
    }
}

/// Operation kinds of the PD-157 mix, in report order.
const OPS: [&str; 5] = ["get", "update", "replace", "query", "transfer"];
/// Ops at least this slow are logged with their start time (PD-233 latency diagnosis).
const SLOW_US: u32 = 50_000;
/// Cap of the slow-op log, so a pathological run cannot exhaust the runner's memory.
const SLOW_CAP: usize = 500_000;

#[derive(Default)]
struct Window {
    /// Latencies per op kind (index into `OPS`).
    lat_us: [Vec<u32>; 5],
    ops: u64,
    failed: u64,
    transfers: u64,
    transfer_conflicts: u64,
    rss_max: u64,
    errors: Vec<String>,
}

struct Server {
    child: Child,
    grpc: String,
    http: String,
}

/// Storage gauges and counters of the node at one sample (PD-233): the memory gauges split
/// the RSS into the bounded caches and the rest; the counters date flushes and compactions so
/// latency spikes can be matched against them.
#[derive(Default, Clone, Copy)]
struct NodeStats {
    block_cache: u64,
    memtables: u64,
    sst_files: u64,
    l0_files: u64,
    flushes: u64,
    compactions: u64,
    compaction_bytes: u64,
    running_compactions: u64,
    cache_hits: u64,
    cache_misses: u64,
}

/// Reads `/metrics` with one driver session token, logging in again when it is refused.
struct Scraper {
    addr: String,
    pw: String,
    token: Option<String>,
}

/// One plain-HTTP/1.1 request to the node's REST listener (the soak node runs without TLS,
/// ADR-034), returning the body. `Connection: close` lets the body run to EOF.
async fn http(addr: &str, req: &str) -> Res<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await?;
    s.write_all(req.as_bytes()).await?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").ok_or("malformed HTTP reply")?;
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!("HTTP {}", head.lines().next().unwrap_or("")).into());
    }
    Ok(body.to_owned())
}

/// Finds `key` anywhere in a JSON value (the login reply may sit inside an envelope).
fn find_str(v: &serde_json::Value, key: &str) -> Option<String> {
    match v {
        serde_json::Value::Object(m) => m
            .get(key)
            .and_then(|x| x.as_str().map(str::to_owned))
            .or_else(|| m.values().find_map(|x| find_str(x, key))),
        serde_json::Value::Array(a) => a.iter().find_map(|x| find_str(x, key)),
        _ => None,
    }
}

impl Scraper {
    async fn login(&self) -> Res<String> {
        let addr = &self.addr;
        let login = serde_json::json!({"user": "admin", "password": self.pw, "delivery": "token"})
            .to_string();
        let reply = http(
            addr,
            &format!(
                "POST /api/v1/auth/login HTTP/1.1\r\nHost: {addr}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{login}",
                login.len()
            ),
        )
        .await?;
        Ok(find_str(&serde_json::from_str(&reply)?, "sessionToken").ok_or("no token")?)
    }

    async fn get(&self, token: &str) -> Res<String> {
        let addr = &self.addr;
        http(
            addr,
            &format!(
                "GET /metrics HTTP/1.1\r\nHost: {addr}\r\n\
                 Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await
    }

    async fn scrape(&mut self) -> Res<NodeStats> {
        let token = match self.token.take() {
            Some(t) => t,
            None => self.login().await?,
        };
        // One retry with a fresh session: the cached one may have expired.
        let text = if let Ok(t) = self.get(&token).await {
            self.token = Some(token);
            t
        } else {
            let fresh = self.login().await?;
            let t = self.get(&fresh).await?;
            self.token = Some(fresh);
            t
        };
        let value = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
                .and_then(|v| v.trim().parse::<f64>().ok())
                // Whole byte and event counts printed as floats: exact below 2^53.
                .map_or(0, |v| {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let n = v as u64;
                    n
                })
        };
        Ok(NodeStats {
            block_cache: value("rustegon_storage_block_cache_usage_bytes"),
            memtables: value("rustegon_storage_memtable_bytes"),
            sst_files: value("rustegon_storage_sst_files"),
            l0_files: value("rustegon_storage_l0_files"),
            flushes: value("rustegon_storage_flushes_total"),
            compactions: value("rustegon_storage_compactions_total"),
            compaction_bytes: value("rustegon_storage_compaction_bytes_total"),
            running_compactions: value("rustegon_storage_running_compactions"),
            cache_hits: value("rustegon_storage_block_cache_hits_total"),
            cache_misses: value("rustegon_storage_block_cache_misses_total"),
        })
    }
}

fn password() -> Res<String> {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw)?;
    Ok(raw
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) % 62]))
        .collect())
}

fn exe(dir: &Path, name: &str) -> PathBuf {
    dir.join(if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    })
}

async fn init_node(a: &Args, pw_file: &Path) -> Res<()> {
    let out = Command::new(exe(&a.bin_dir, "rustegon"))
        .args(["init", "--data-dir"])
        .arg(a.work_dir.join("data"))
        .args([
            "--grpc-port",
            "0",
            "--http-port",
            "0",
            "--admin-password-file",
        ])
        .arg(pw_file)
        .arg("--non-interactive")
        .stdin(Stdio::null())
        .output()
        .await?;
    if !out.status.success() {
        return Err(format!(
            "rustegon init failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

async fn start_server(a: &Args, pw_file: &Path) -> Res<Server> {
    let mut child = Command::new(exe(&a.bin_dir, "rustegond"))
        .arg("--config")
        .arg(a.work_dir.join("data").join("rustegon.toml"))
        .arg("--admin-password-file")
        .arg(pw_file)
        .args(["--set", "log.stderr=false"])
        .arg("--set")
        .arg(format!("gc.ttl_secs={}", a.gc_ttl.as_secs()))
        .args(a.sets.iter().flat_map(|s| ["--set", s.as_str()]))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let mut lines = BufReader::new(stdout).lines();
    let ready = tokio::time::timeout(Duration::from_secs(120), async {
        while let Some(line) = lines.next_line().await? {
            if line.starts_with("rustegond ready") {
                return Ok::<_, std::io::Error>(Some(line));
            }
        }
        Ok(None)
    })
    .await??
    .ok_or("rustegond exited before ready")?;
    // Keep draining stdout so the server never blocks on a full pipe.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    let field = |k: &str| {
        ready
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix(k))
            .map(str::to_owned)
            .ok_or(format!("no {k} in the ready line"))
    };
    Ok(Server {
        child,
        grpc: field("grpc=")?,
        http: field("http=")?,
    })
}

/// One PowerShell kept open for the whole run (PD-233): a fresh one per sample cost 0.2–1.3 s
/// and a cold CIM query several seconds. Each line written to it returns one JSON line:
/// `rss` (working set) and `private` (committed private bytes: grows with the heap, is not
/// trimmed by the OS as the working set is) of the node, cumulative `cpu` seconds per process
/// name (processes >= 1 s; protected
/// ones such as Defender report none and only show in the host figure), and the raw host
/// counters `idle`/`ts` (100 ns units, `_Total` is already the mean over the cores: busy
/// share = 1 - Δidle / Δts; per-process `cpu` deltas are in cores, out of `logical_cpus`).
struct Probe {
    _child: Child,
    stdin: tokio::process::ChildStdin,
    out: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
}

const PROBE_PS: &str = "while ($null -ne [Console]::In.ReadLine()) { \
    $p = Get-Process; $c = @{}; \
    foreach ($x in $p) { if ($x.CPU -ge 1) { $c[$x.ProcessName] += $x.CPU } }; \
    $h = Get-CimInstance Win32_PerfRawData_PerfOS_Processor -Filter \"Name='_Total'\"; \
    $n = $p | Where-Object Id -eq $env:SOAK_PID; \
    [Console]::Out.WriteLine((@{ rss = $n.WorkingSet64; private = $n.PrivateMemorySize64; \
      cpu = $c; \
      idle = $h.PercentProcessorTime; ts = $h.Timestamp_Sys100NS } | ConvertTo-Json -Compress)); \
    [Console]::Out.Flush() }";

impl Probe {
    fn start(pid: u32) -> Res<Self> {
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", PROBE_PS])
            .env("SOAK_PID", pid.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().ok_or("probe stdin")?;
        let out = BufReader::new(child.stdout.take().ok_or("probe stdout")?).lines();
        Ok(Self {
            _child: child,
            stdin,
            out,
        })
    }

    /// The node's RSS and the CPU sample (`Null` when the probe fails: diagnostic only).
    async fn sample(&mut self) -> (u64, serde_json::Value) {
        use tokio::io::AsyncWriteExt;
        if self.stdin.write_all(b"\n").await.is_err() {
            return (0, serde_json::Value::Null);
        }
        let Ok(Some(line)) = self.out.next_line().await else {
            return (0, serde_json::Value::Null);
        };
        let mut v: serde_json::Value =
            serde_json::from_str(&line).unwrap_or(serde_json::Value::Null);
        let rss = v
            .get("rss")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if let Some(o) = v.as_object_mut() {
            o.remove("rss");
        }
        (rss, v)
    }
}

/// Resident set size of a process in bytes (0 when it cannot be read).
/// shortcut: CPU is sampled on Windows only (the [`Probe`]); add /proc/stat parsing when the
/// soak diagnosis runs on Linux.
fn rss_linux(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("VmRSS:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        })
        .map_or(0, |kb| kb * 1024)
}

fn dir_size(p: &Path) -> u64 {
    std::fs::read_dir(p).map_or(0, |rd| {
        rd.flatten()
            .map(|e| match e.metadata() {
                Ok(m) if m.is_dir() => dir_size(&e.path()),
                Ok(m) => m.len(),
                Err(_) => 0,
            })
            .sum()
    })
}

async fn connect(grpc: &str, pw: &str) -> Res<Client> {
    let client = Client::from_connection_string(&format!("rustegon://admin:{pw}@{grpc}/soak"))?;
    client.connect().await?;
    Ok(client)
}

async fn balance_sum(c: &Client) -> Res<i64> {
    let all = c
        .database("soak")
        .collection("accounts")
        .find(Filter::empty())
        .to_list()
        .await?;
    let mut sum = 0;
    for d in &all {
        match d.get("balance") {
            Some(Value::Int64(v)) => sum += v,
            other => return Err(format!("bad balance {other:?}").into()),
        }
    }
    Ok(sum)
}

async fn doc_count(c: &Client) -> Res<i64> {
    let mut cur = c
        .database("soak")
        .collection("docs")
        .find(Filter::empty())
        .project(Projection::include(["_id"]))
        .cursor()
        .await?;
    let mut n = 0;
    while cur.next().await?.is_some() {
        n += 1;
    }
    Ok(n)
}

async fn setup(c: &Client, keys: i64) -> Res<()> {
    c.create_database("soak").await?;
    let db = c.database("soak");
    db.create_collection("docs").await?;
    db.create_collection("accounts").await?;
    let docs = db.collection("docs");
    docs.create_index("by_g", IndexKeys::asc("g")).await?;
    let mut rng = Rng::new()?;
    let mut k = 0;
    while k < keys {
        let batch = (k..(k + 500).min(keys))
            .map(|i| doc! { "_id" => i, "g" => i % 1000, "p" => rng.payload(), "v" => 0i64 })
            .collect();
        docs.insert_many(batch).await?;
        k += 500;
    }
    let accounts = (0..ACCOUNTS)
        .map(|i| doc! { "_id" => i, "balance" => START_BALANCE })
        .collect();
    db.collection("accounts").insert_many(accounts).await?;
    Ok(())
}

/// Picks the kind of the next op (index into `OPS`): the PD-157 mix.
fn op_kind(rng: &mut Rng) -> usize {
    match rng.below(100) {
        0..40 => 0,
        40..55 => 1,
        55..60 => 2,
        60..85 => 3,
        _ => 4,
    }
}

/// One operation of the PD-157 mix.
async fn one_op(c: &Client, rng: &mut Rng, key: i64, kind: usize) -> Result<(), rustegon::Error> {
    let docs = c.database("soak").collection("docs");
    match kind {
        0 => {
            docs.find_by_id(key).await?;
        }
        1 => {
            docs.update_one(
                Filter::id(key),
                Update::new().set("p", rng.payload()).inc("v", 1i64),
            )
            .await?;
        }
        2 => {
            docs.delete_one(Filter::id(key)).await?;
            docs.insert_one(
                doc! { "_id" => key, "g" => key % 1000, "p" => rng.payload(), "v" => 0i64 },
            )
            .await?;
        }
        3 => {
            docs.find(Filter::eq("g", rng.below_i64(1000)))
                .limit(20)
                .to_list()
                .await?;
        }
        _ => {
            let a = rng.below_i64(ACCOUNTS);
            let b = (a + 1 + rng.below_i64(ACCOUNTS - 1)) % ACCOUNTS;
            let amount = rng.below_i64(10) + 1;
            c.with_transaction(TransactionOptions::new(), |tx| async move {
                let acct = tx.collection("accounts");
                acct.update_one(Filter::id(a), Update::new().inc("balance", -amount))
                    .await?;
                acct.update_one(Filter::id(b), Update::new().inc("balance", amount))
                    .await?;
                Ok(())
            })
            .await?;
        }
    }
    Ok(())
}

fn p99(lat: &mut [u32]) -> u32 {
    if lat.is_empty() {
        return 0;
    }
    lat.sort_unstable();
    lat[(lat.len() * 99 / 100).min(lat.len() - 1)]
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    match run().await {
        Ok(true) => std::process::exit(0),
        Ok(false) => std::process::exit(1),
        Err(e) => {
            eprintln!("soak: run aborted: {e}");
            std::process::exit(2);
        }
    }
}

#[allow(clippy::too_many_lines)] // one linear script: setup → load → judge
async fn run() -> Res<bool> {
    let a = parse_args()?;
    if a.work_dir.exists() {
        return Err(format!(
            "{} exists: remove it first (never reused)",
            a.work_dir.display()
        )
        .into());
    }
    std::fs::create_dir_all(&a.work_dir)?;
    let pw = password()?;
    let pw_file = a.work_dir.join("admin.pw");
    std::fs::write(&pw_file, &pw)?;
    init_node(&a, &pw_file).await?;
    let mut server = start_server(&a, &pw_file).await?;
    let pid = server.child.id().ok_or("no pid")?;
    let client = connect(&server.grpc, &pw).await?;
    eprintln!("soak: node up at {}, loading {} docs", server.grpc, a.keys);
    setup(&client, a.keys).await?;

    let windows: Arc<Mutex<Vec<Window>>> = Arc::new(Mutex::new(
        (0..WINDOWS).map(|_| Window::default()).collect(),
    ));
    let window_len = a.duration / u32::try_from(WINDOWS)?;
    let start = Instant::now();
    // Wall time of `start`: aligns the report's `t_ms` / slow-op times with the node log (PD-233).
    let start_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let window_of = move |t: Instant| {
        usize::try_from((t - start).as_nanos() / window_len.as_nanos().max(1)).unwrap_or(WINDOWS)
    };

    // (ms since start, op kind, latency us) of every op >= SLOW_US.
    let slow: Arc<Mutex<Vec<(u64, usize, u32)>>> = Arc::new(Mutex::new(Vec::new()));
    let mut tasks = Vec::new();
    let period = Duration::from_secs_f64(f64::from(a.workers) / f64::from(a.rate));
    for w in 0..a.workers {
        let (client, windows, slow) = (client.clone(), windows.clone(), slow.clone());
        let (keys, workers) = (a.keys, i64::from(a.workers));
        tasks.push(tokio::spawn(async move {
            let mut rng = Rng::new()?;
            let mut tick = tokio::time::interval(period);
            // Burst: a slow op delays the next ticks instead of dropping them, so the achieved rate
            // measures whether the server keeps up, not whether every op beat the 40 ms period
            // (PD-232: with Skip, 1 % of ops over 40 ms already failed the rate check).
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
            loop {
                tick.tick().await;
                let t0 = Instant::now();
                let win = window_of(t0);
                if win >= WINDOWS {
                    return Ok::<_, Box<dyn Error + Send + Sync>>(());
                }
                // Each worker owns the keys ≡ w (mod workers): delete + reinsert never races.
                let key = rng.below_i64(keys / workers) * workers + i64::from(w);
                let kind = op_kind(&mut rng);
                let r = one_op(&client, &mut rng, key, kind).await;
                let us = u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX);
                if us >= SLOW_US {
                    let mut sl = slow.lock().map_err(|_| "poisoned")?;
                    if sl.len() < SLOW_CAP {
                        let ms = u64::try_from((t0 - start).as_millis()).unwrap_or(u64::MAX);
                        sl.push((ms, kind, us));
                    }
                }
                let mut ws = windows.lock().map_err(|_| "poisoned")?;
                let s = &mut ws[win];
                s.ops += 1;
                s.lat_us[kind].push(us);
                if kind == 4 {
                    s.transfers += 1;
                }
                match r {
                    Ok(()) => {}
                    Err(e) if e.is(rustegon::ErrorClass::TransactionConflict) => {
                        s.transfer_conflicts += 1;
                    }
                    Err(e) => {
                        s.failed += 1;
                        if s.errors.len() < 10 {
                            s.errors.push(e.to_string());
                        }
                    }
                }
            }
        }));
    }

    // Sampler: RSS every 10 s (max per window); disk and balance sum at each window end.
    let data_dir = a.work_dir.join("data");
    let mut disk = Vec::new();
    let mut sums = Vec::new();
    let mut mem = Vec::new();
    let mut scraper = Scraper {
        addr: server.http.clone(),
        pw: pw.clone(),
        token: None,
    };
    // Node counters every sample (10 s) and the start/duration of each RSS probe (PD-233):
    // they date flushes, compactions and cache misses against the slow-op log.
    let mut samples = Vec::new();
    let mut probes: Vec<(u64, u64)> = Vec::new();
    let ms_since = |t: Instant| u64::try_from((t - start).as_millis()).unwrap_or(u64::MAX);
    let mut probe = if cfg!(windows) {
        Some(Probe::start(pid)?)
    } else {
        None
    };
    let mut next_end = 1;
    while next_end <= WINDOWS {
        tokio::time::sleep(Duration::from_secs(10).min(window_len)).await;
        let now = Instant::now();
        let (r, cpu) = match probe.as_mut() {
            Some(p) => p.sample().await,
            None => (rss_linux(pid), serde_json::Value::Null),
        };
        probes.push((ms_since(now), ms_since(Instant::now()) - ms_since(now)));
        if let Ok(st) = scraper.scrape().await {
            samples.push(serde_json::json!({
                "rss_bytes": r, "private_bytes": cpu.get("private"),
                "cpu": cpu,
                "t_ms": ms_since(now), "l0_files": st.l0_files, "sst_files": st.sst_files,
                "flushes": st.flushes, "compactions": st.compactions,
                "running_compactions": st.running_compactions,
                "compaction_bytes": st.compaction_bytes, "memtable_bytes": st.memtables,
                "block_cache_bytes": st.block_cache, "cache_hits": st.cache_hits,
                "cache_misses": st.cache_misses,
            }));
        }
        let win = window_of(now).min(WINDOWS - 1);
        {
            let mut ws = windows.lock().map_err(|_| "poisoned")?;
            ws[win].rss_max = ws[win].rss_max.max(r);
        }
        while next_end <= WINDOWS && now >= start + window_len * u32::try_from(next_end)? {
            disk.push(dir_size(&data_dir));
            sums.push(balance_sum(&client).await?);
            // Diagnostic only (PD-233): a failed scrape records zeros, it never aborts the run.
            let m = scraper.scrape().await.unwrap_or_else(|e| {
                eprintln!("soak: cannot read node metrics: {e}");
                NodeStats::default()
            });
            mem.push(m);
            eprintln!(
                "soak: window {next_end}/{WINDOWS} done, rss {} MiB, block cache {} MiB, \
                 memtables {} MiB, ssts {}",
                r >> 20,
                m.block_cache >> 20,
                m.memtables >> 20,
                m.sst_files
            );
            next_end += 1;
        }
    }
    for t in tasks {
        t.await??;
    }

    // Hard kill, restart, check that every acknowledged write survived.
    let count_before = doc_count(&client).await?;
    client.close().await;
    server.child.kill().await?;
    let mut server = start_server(&a, &pw_file).await?;
    let client = connect(&server.grpc, &pw).await?;
    let sum_after = balance_sum(&client).await?;
    let count_after = doc_count(&client).await?;
    client.close().await;
    server.child.kill().await?;

    // Judge (PD-157).
    let mut ws = windows.lock().map_err(|_| "poisoned")?;
    let base_p99 = p99(&mut ws[0].lat_us.concat());
    let target_per_window = f64::from(a.rate) * window_len.as_secs_f64();
    let rss_base = ws.get(1).map_or(0, |w| w.rss_max);
    let mut checks: Vec<(String, bool)> = Vec::new();
    let mut rows = Vec::new();
    let (mut transfers, mut conflicts, mut failed) = (0u64, 0u64, 0u64);
    let limit = (base_p99 * 6 / 5).max(base_p99 + 5_000).min(100_000);
    for (i, w) in ws.iter_mut().enumerate() {
        let p = p99(&mut w.lat_us.concat());
        let p_ops: serde_json::Map<_, _> = OPS
            .iter()
            .zip(w.lat_us.iter_mut())
            .map(|(name, l)| ((*name).to_owned(), serde_json::json!(p99(l))))
            .collect();
        #[allow(clippy::cast_precision_loss)] // op counts are far below 2^52
        let rate_ok = w.ops as f64 >= 0.99 * target_per_window;
        checks.push((
            format!("window {} p99 {p} us <= {limit} us", i + 1),
            p <= limit,
        ));
        checks.push((
            format!("window {} rate {} ops >= 99 % of target", i + 1, w.ops),
            rate_ok,
        ));
        transfers += w.transfers;
        conflicts += w.transfer_conflicts;
        failed += w.failed;
        rows.push(serde_json::json!({
            "window": i + 1, "ops": w.ops, "p99_us": p, "p99_us_by_op": p_ops,
            "failed": w.failed,
            "transfers": w.transfers, "transfer_conflicts": w.transfer_conflicts,
            "rss_max_bytes": w.rss_max, "disk_bytes": disk.get(i), "balance_sum": sums.get(i),
            "block_cache_bytes": mem.get(i).map(|m| m.block_cache),
            "memtable_bytes": mem.get(i).map(|m| m.memtables),
            "sst_files": mem.get(i).map(|m| m.sst_files),
            "errors": w.errors,
        }));
    }
    // What one window as long as the run would report (an hourly window of the 24 h run).
    let run_p99 = p99(&mut ws
        .iter()
        .flat_map(|w| w.lat_us.concat())
        .collect::<Vec<_>>());
    eprintln!("soak: p99 of the whole run {run_p99} us (window limit {limit} us)");
    let expected_sum = ACCOUNTS * START_BALANCE;
    let rss_last = ws.last().map_or(0, |w| w.rss_max);
    // PD-232: the history kept grows until `gc.ttl` (plus one 5 min GC period) has passed, so
    // the disk baseline is the first window ending after that; a shorter run cannot judge it.
    let disk_base_idx = usize::try_from(
        (a.gc_ttl + Duration::from_secs(300))
            .as_nanos()
            .div_ceil(window_len.as_nanos().max(1)),
    )
    .unwrap_or(WINDOWS);
    let (disk_base, disk_end) = (
        disk.get(disk_base_idx).copied().unwrap_or(0),
        disk.last().copied().unwrap_or(0),
    );
    checks.push((format!("failed ops {failed} == 0"), failed == 0));
    checks.push((
        format!("transfer conflicts {conflicts} <= 0.1 % of {transfers}"),
        conflicts * 1000 <= transfers,
    ));
    checks.push((
        format!("rss last window {rss_last} <= 1.10 x window 2 {rss_base}"),
        rss_base > 0 && rss_last * 10 <= rss_base * 11,
    ));
    if disk_base_idx + 1 < WINDOWS {
        checks.push((
            format!(
                "disk end {disk_end} <= 1.5 x window {} {disk_base}",
                disk_base_idx + 1
            ),
            disk_end * 2 <= disk_base * 3,
        ));
    } else {
        eprintln!("soak: disk check skipped: the run is shorter than gc.ttl + 2 windows");
    }
    checks.push((
        format!("balance sum constant at {expected_sum} in every window"),
        sums.len() == WINDOWS && sums.iter().all(|s| *s == expected_sum),
    ));
    checks.push((
        format!("balance sum after kill+restart {sum_after}"),
        sum_after == expected_sum,
    ));
    checks.push((
        format!(
            "docs before kill {count_before}, after restart {count_after}, expected {}",
            a.keys
        ),
        count_before == a.keys && count_after == a.keys,
    ));
    let pass = checks.iter().all(|(_, ok)| *ok);
    for (name, ok) in &checks {
        eprintln!("soak: {} {name}", if *ok { "ok  " } else { "FAIL" });
    }
    eprintln!("soak: {}", if pass { "PASS" } else { "FAIL" });
    if let Some(out) = &a.out {
        let report = serde_json::json!({
            "benchmark": "soak-1n", "decision": "PD-157", "pass": pass,
            "duration_s": a.duration.as_secs(), "rate": a.rate, "workers": a.workers,
            "keys": a.keys, "gc_ttl_s": a.gc_ttl.as_secs(), "sets": a.sets,
            "driver": rustegon::VERSION,
            "checks": checks.iter()
                .map(|(n, ok)| serde_json::json!({"check": n, "ok": ok}))
                .collect::<Vec<_>>(),
            "windows": rows,
            "p99_us_run": run_p99,
            "start_unix_ms": start_unix_ms,
            "client_pid": std::process::id(),
            "logical_cpus": std::thread::available_parallelism().map_or(0, std::num::NonZero::get),
            "samples": samples,
            "rss_probes_ms": probes,
            "slow_op_threshold_us": SLOW_US,
            "slow_ops": slow.lock().map_err(|_| "poisoned")?.iter()
                .map(|(ms, k, us)| serde_json::json!([ms, OPS[*k], us]))
                .collect::<Vec<_>>(),
        });
        std::fs::write(out, serde_json::to_string_pretty(&report)?)?;
    }
    Ok(pass)
}
