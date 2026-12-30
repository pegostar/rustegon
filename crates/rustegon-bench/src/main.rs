// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon-bench`: runs benchmark workloads and writes results with an environment manifest
//! into `bench/results/` (performance-benchmarks.md §2). Numbers are quoted only from those
//! files (implementation-rules.md §4).

use std::{path::PathBuf, process::ExitCode, sync::Arc};

use clap::{Parser, Subcommand};
use rustegon_bench::{cpu, import, manifest::Manifest, server, storage};
use rustegon_sim_api::{Clock, FileSystem, OpenMode, OsRng, Rng, StdFileSystem, SystemClock};

#[derive(Parser)]
#[command(name = "rustegon-bench", about = "Rustegon benchmark runner")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Storage engine microbenchmarks (BM-STO-*).
    Storage(Args),
    /// Single-core benchmarks without a store (BM-DOC-01, BM-PLAN-01); `--dir` is not used.
    Cpu(Args),
    /// Bulk import fast path (BM-BLK-02, NFR-PERF-009).
    Import(Args),
    /// A workload through the Rust driver against running nodes (performance-benchmarks.md
    /// §2a). `--dir` is not used; the connection string is read from `RUSTEGON_BENCH_URI`, so
    /// that its password is in no command line.
    Server(Args),
}

#[derive(clap::Args)]
struct Args {
    /// Workload definition (`bench/workloads/*.toml`).
    #[arg(long)]
    workload: PathBuf,
    /// Scratch directory for the store (must not hold one); on the device under test.
    #[arg(long)]
    dir: PathBuf,
    /// Directory receiving `<date>-<workload>-<env>.json`.
    #[arg(long, default_value = "bench/results")]
    out: PathBuf,
    /// Environment label: `REF-1N` only on reference hardware, otherwise e.g. `dev-laptop`.
    #[arg(long)]
    env: String,
    /// Commit being measured (e.g. `git rev-parse HEAD`).
    #[arg(long, default_value = "unknown")]
    commit: String,
    /// Free-form notes for the manifest (file system, disk model, power plan, ...).
    #[arg(long, default_value = "")]
    notes: String,
    /// JSON file describing the host (CPU, RAM, disk, file system, OS build, toolchain),
    /// embedded verbatim as `environment.host` (written by `scripts/bench-host.ps1`).
    #[arg(long)]
    host_file: Option<PathBuf>,
    /// Run label appended to the result file name (e.g. `r1` for repetition 1).
    #[arg(long)]
    label: Option<String>,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(path) => {
            // The output path is the result of the command: print it for scripts.
            #[allow(clippy::print_stdout)]
            {
                println!("{}", path.display());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!("rustegon-bench: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<PathBuf, String> {
    let fs: Arc<dyn FileSystem> = Arc::new(StdFileSystem);
    let clock = SystemClock::new();
    let (args, id, result) = match cli.command {
        Command::Storage(args) => {
            let text = read_to_string(fs.as_ref(), &args.workload)?;
            let workload: storage::Workload = toml::from_str(&text).map_err(|e| e.to_string())?;
            let result =
                storage::run(&fs, &clock, &args.dir, &workload).map_err(|e| e.to_string())?;
            let result = serde_json::to_value(result).map_err(|e| e.to_string())?;
            (args, workload.id, result)
        }
        Command::Cpu(args) => {
            let text = read_to_string(fs.as_ref(), &args.workload)?;
            let workload: cpu::Workload = toml::from_str(&text).map_err(|e| e.to_string())?;
            let result = cpu::run(&clock, &workload)?;
            let result = serde_json::to_value(result).map_err(|e| e.to_string())?;
            (args, workload.id, result)
        }
        Command::Import(args) => {
            let text = read_to_string(fs.as_ref(), &args.workload)?;
            let workload: import::Workload = toml::from_str(&text).map_err(|e| e.to_string())?;
            let shared_clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
            let rng: Arc<dyn Rng> = Arc::new(OsRng);
            let result = import::run(&fs, &shared_clock, &rng, &args.dir, &workload)
                .map_err(|e| e.to_string())?;
            let result = serde_json::to_value(result).map_err(|e| e.to_string())?;
            (args, workload.id, result)
        }
        Command::Server(args) => {
            let text = read_to_string(fs.as_ref(), &args.workload)?;
            let workload: server::Workload = toml::from_str(&text).map_err(|e| e.to_string())?;
            let uri = std::env::var("RUSTEGON_BENCH_URI")
                .map_err(|_| "RUSTEGON_BENCH_URI is not set".to_owned())?;
            let shared_clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
            // A collection per run: results of two runs never mix.
            let stamp = clock
                .wall()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let collection = format!("{}_{stamp}", workload.id.to_lowercase().replace('-', "_"));
            let id = workload.id.clone();
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let run = runtime.spawn(server::run(shared_clock, uri, collection, workload));
            let result = runtime.block_on(run).map_err(|e| e.to_string())??;
            let result = serde_json::to_value(result).map_err(|e| e.to_string())?;
            (args, id, result)
        }
    };
    let Args {
        out,
        env,
        commit,
        notes,
        host_file,
        label,
        ..
    } = args;
    let host = match &host_file {
        Some(path) => serde_json::from_str(&read_to_string(fs.as_ref(), path)?)
            .map_err(|e| format!("{}: {e}", path.display()))?,
        None => serde_json::Value::Null,
    };
    let mut manifest = Manifest::collect(&env, &commit, &notes, clock.wall());
    manifest.host = host;
    let body = serde_json::to_vec_pretty(&serde_json::json!({
        "environment": manifest,
        "result": result,
    }))
    .map_err(|e| e.to_string())?;
    fs.create_dir_all(&out).map_err(|e| e.to_string())?;
    let label = label
        .map(|l| format!("-{}", l.to_lowercase()))
        .unwrap_or_default();
    let path = out.join(format!(
        "{}-{}{label}-{}.json",
        manifest.date,
        id.to_lowercase(),
        env.to_lowercase()
    ));
    let mut file = fs
        .open(&path, OpenMode::CreateNew)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.append(&body).map_err(|e| e.to_string())?;
    file.sync_data().map_err(|e| e.to_string())?;
    Ok(path)
}

fn read_to_string(fs: &dyn FileSystem, path: &std::path::Path) -> Result<String, String> {
    let file = fs
        .open(path, OpenMode::Read)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let size =
        usize::try_from(file.size().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let mut buf = vec![0; size];
    file.read_exact_at(&mut buf, 0).map_err(|e| e.to_string())?;
    String::from_utf8(buf).map_err(|e| e.to_string())
}
