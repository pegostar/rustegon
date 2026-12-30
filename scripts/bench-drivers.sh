#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# BM-DRV-01: what the .NET and Java drivers add to a point read, beside the Rust driver (the
# native client), on one node. Target: p99 at most 0.3 ms above it.
# Usage: scripts/bench-drivers.sh ROUNDS DIR ENV-LABEL [OUT]    DIR must not exist; OUT defaults
#        to bench/results. HOST_FILE: the host manifest (scripts/bench-host.ps1).
#
# Contract of the three programs: connect to RUSTEGON_URI, read documents n * 7919 % 1000 of
# `point_reads` one at a time for n = 0...29 999, print p50 and p99 in microseconds of the last
# 20 000 (the first 10 000 warm the JITs up). They run one at a time, in turn, ROUNDS times; the
# added latency is the median over the rounds of the difference within a round.
set -euo pipefail
cd "$(dirname "$0")/.."
rounds="${1:?ROUNDS}"; dir="${2:?DIR}"; label="${3:?ENV-LABEL}"; out="${4:-bench/results}"
bin="${RUSTEGON_BIN_DIR:-target/release}"
cargo build -q --locked --release --manifest-path drivers/rust/Cargo.toml --example point_reads
dotnet build -c Release -v quiet --nologo bench/drivers/dotnet >&2
(cd drivers/java && ./gradlew -q :samples:installDist) >&2
scripts/bench-cluster.sh start 1 "$dir" --set rate_limit.request_per_ip_per_sec=0 >/dev/null
trap 'scripts/bench-cluster.sh stop "$dir"' EXIT
dir="$(cd "$dir" && (pwd -W 2>/dev/null || pwd))"
RUSTEGON_URI="$(cat "$dir/uri")"; export RUSTEGON_URI
documents="$(python -c "print(','.join('{_id:%d,pad:\'%s\'}' % (i, 'x' * 898) for i in range(1000)))")"
printf 'CREATE DATABASE bench;\nCREATE COLLECTION bench.point_reads;\nINSERT INTO bench.point_reads VALUES %s;\n' \
  "$documents" > "$dir/load.rgql"
"$bin/rustegon" shell --host 127.0.0.1 --port 17701 --user admin --password-file "$dir/admin.pw" \
  < "$dir/load.rgql" >/dev/null
for _ in $(seq 1 "$rounds"); do
  echo "rust $(drivers/rust/target/release/examples/point_reads)"
  echo "dotnet $(dotnet bench/drivers/dotnet/bin/Release/net10.0/PointReads.dll)"
  echo "java $(java -cp "drivers/java/samples/build/install/samples/lib/*" bench/drivers/PointReads.java)"
done | tr -d '\r' | tee "$dir/rounds.txt" >&2
python - "$dir/rounds.txt" "$out" "$label" "$rounds" "$(git rev-parse --short=8 HEAD)" "${HOST_FILE:-}" <<'P'
import datetime, json, statistics, sys
rounds_file, out, label, rounds, commit, host = sys.argv[1:]
runs = {"rust": [], "dotnet": [], "java": []}
for line in open(rounds_file):
    name, p50, p99 = line.split()
    runs[name].append({"p50": float(p50), "p99": float(p99)})
if any(len(r) != int(rounds) for r in runs.values()):
    sys.exit("a program did not report every round")
added = {name: {q: round(statistics.median(a[q] - b[q] for a, b in zip(runs[name], runs["rust"])), 1)
                for q in ("p50", "p99")} for name in ("dotnet", "java")}
path = f"{out}/{datetime.date.today()}-bm-drv-01-{label}.json"
with open(path, "x", encoding="utf-8") as f:
    json.dump({"environment": {"env": label, "commit": commit,
                               "host": json.load(open(host, encoding="utf-8")) if host else None},
               "result": {"id": "BM-DRV-01", "micros": runs, "added_micros": added}}, f, indent=2)
print(path, "added us over the Rust driver:", added)
P
