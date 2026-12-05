// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Throwaway read probe (PD-233): starts `rustegond` on an existing soak work directory and
//! measures latency and block-cache lookups per operation for the soak's read shapes.
//!
//! ```text
//! cargo run --release --example qprobe -- --bin-dir ../../target/release --work-dir <dir>
//! ```

use std::{
    error::Error,
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};

use rustegon::{Client, Filter};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

async fn http(addr: &str, req: &str) -> Res<String> {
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

async fn login(addr: &str, pw: &str) -> Res<String> {
    let login =
        serde_json::json!({"user": "admin", "password": pw, "delivery": "token"}).to_string();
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

/// `name` values of `/metrics`.
async fn metrics(addr: &str, token: &str, names: &[&str]) -> Res<Vec<f64>> {
    let text = http(
        addr,
        &format!(
            "GET /metrics HTTP/1.1\r\nHost: {addr}\r\n\
             Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    Ok(names
        .iter()
        .map(|n| {
            text.lines()
                .find_map(|l| l.strip_prefix(n)?.strip_prefix(' '))
                .and_then(|v| v.trim().parse::<f64>().ok())
                .unwrap_or(0.0)
        })
        .collect())
}

/// CPU seconds (user + kernel) of process `pid` (Windows; 0 elsewhere).
fn cpu_secs(pid: u32) -> f64 {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!("(Get-Process -Id {pid}).TotalProcessorTime.TotalSeconds"),
        ])
        .output();
    out.ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .replace(',', ".")
                .parse()
                .ok()
        })
        .unwrap_or(0.0)
}

#[derive(Clone, Copy)]
enum Shape {
    Query,
    QueryBatch20,
    QueryAll,
    Get,
}

async fn one(c: &Client, shape: Shape, x: i64) -> Result<usize, rustegon::Error> {
    let docs = c.database("soak").collection("docs");
    Ok(match shape {
        Shape::Query => docs
            .find(Filter::eq("g", x % 1000))
            .limit(20)
            .to_list()
            .await?
            .len(),
        Shape::QueryBatch20 => docs
            .find(Filter::eq("g", x % 1000))
            .limit(20)
            .batch_size(20)
            .to_list()
            .await?
            .len(),
        Shape::QueryAll => docs.find(Filter::eq("g", x % 1000)).to_list().await?.len(),
        Shape::Get => usize::from(docs.find_by_id(x % 100_000).await?.is_some()),
    })
}

#[tokio::main]
async fn main() -> Res<()> {
    let mut bin_dir = PathBuf::new();
    let mut work_dir = PathBuf::new();
    let mut n: u64 = 2000;
    let mut sets: Vec<String> = Vec::new();
    let mut only: Option<String> = None;
    let mut only_workers: Option<u64> = None;
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().ok_or("missing value")?;
        match k.as_str() {
            "--bin-dir" => bin_dir = v.into(),
            "--work-dir" => work_dir = v.into(),
            "--n" => n = v.parse()?,
            "--set" => sets.push(v),
            "--shape" => only = Some(v),
            "--workers" => only_workers = Some(v.parse()?),
            _ => return Err(format!("unknown argument {k}").into()),
        }
    }
    let pw = std::fs::read_to_string(work_dir.join("admin.pw"))?;
    let mut child = Command::new(bin_dir.join("rustegond.exe"))
        .arg("--config")
        .arg(work_dir.join("data").join("rustegon.toml"))
        .arg("--admin-password-file")
        .arg(work_dir.join("admin.pw"))
        .args(["--set", "log.stderr=false", "--set", "gc.ttl_secs=14400"])
        .args(sets.iter().flat_map(|s| ["--set", s.as_str()]))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id().ok_or("no pid")?;
    let mut lines = BufReader::new(child.stdout.take().ok_or("no stdout")?).lines();
    let ready = loop {
        let line = lines
            .next_line()
            .await?
            .ok_or("rustegond exited before ready")?;
        if line.starts_with("rustegond ready") {
            break line;
        }
    };
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    let field = |k: &str| {
        ready
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix(k))
            .map(str::to_owned)
            .ok_or(format!("no {k} in the ready line"))
    };
    let (grpc, http_addr) = (field("grpc=")?, field("http=")?);
    let client = Client::from_connection_string(&format!("rustegon://admin:{pw}@{grpc}/soak"))?;
    client.connect().await?;
    let token = login(&http_addr, &pw).await?;
    const NAMES: [&str; 8] = [
        "rustegon_storage_block_cache_hits_total",
        "rustegon_storage_block_cache_misses_total",
        "rustegon_storage_sst_files",
        "rustegon_storage_l0_files",
        "rustegon_storage_memtable_bytes",
        "rustegon_storage_compactions_total",
        "rustegon_storage_flushes_total",
        "rustegon_storage_running_compactions",
    ];
    let m = metrics(&http_addr, &token, &NAMES).await?;
    println!(
        "state: sst_files {} l0_files {} memtable_bytes {}",
        m[2], m[3], m[4]
    );
    println!("shape workers n rows mean_us p50_us p99_us blocks/op cpu_ms/op ops/s");

    for workers in [1u64, 16] {
        for (name, shape) in [
            ("query-limit20", Shape::Query),
            ("query-limit20-batch20", Shape::QueryBatch20),
            ("query-all", Shape::QueryAll),
            ("get", Shape::Get),
        ] {
            if only.as_deref().is_some_and(|o| o != name)
                || only_workers.is_some_and(|w| w != workers)
            {
                continue;
            }
            // Warm the block cache for this shape's keys.
            for i in 0..200 {
                one(&client, shape, i * 7919).await?;
            }
            let before = metrics(&http_addr, &token, &NAMES).await?;
            let cpu0 = cpu_secs(pid);
            let t0 = Instant::now();
            let mut tasks = Vec::new();
            for w in 0..workers {
                let c = client.clone();
                tasks.push(tokio::spawn(async move {
                    let mut lat = Vec::new();
                    let mut rows = 0;
                    for i in 0..n / workers {
                        let x = i64::try_from((w * 1_000_003 + i * 7919) % 1_000_000).unwrap_or(0);
                        let t = Instant::now();
                        rows += one(&c, shape, x).await?;
                        lat.push(u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX));
                    }
                    Ok::<_, rustegon::Error>((lat, rows))
                }));
            }
            let (mut lat, mut rows) = (Vec::new(), 0);
            for t in tasks {
                let (l, r) = t.await??;
                lat.extend(l);
                rows += r;
            }
            let wall = t0.elapsed();
            let cpu = cpu_secs(pid) - cpu0;
            let after = metrics(&http_addr, &token, &NAMES).await?;
            lat.sort_unstable();
            let ops = lat.len() as f64;
            println!(
                "{name} {workers} {} {:.1} {:.0} {} {} {:.0} {:.2} {:.0}",
                lat.len(),
                rows as f64 / ops,
                lat.iter().sum::<u64>() as f64 / ops,
                lat[lat.len() / 2],
                lat[lat.len() * 99 / 100],
                (after[0] + after[1] - before[0] - before[1]) / ops,
                cpu * 1000.0 / ops,
                ops / wall.as_secs_f64(),
            );
            println!(
                "   misses/op {:.1} sst {} l0 {} compactions {} flushes {} running {}",
                (after[1] - before[1]) / ops,
                after[2],
                after[3],
                after[5],
                after[6],
                after[7]
            );
        }
    }
    if only.is_some() {
        tokio::time::sleep(Duration::from_secs(11)).await;
    }
    let _ = child.kill().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}
