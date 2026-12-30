#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# BM-FAIL-01 (NFR-PERF-016, AC-REP-004): kills the leader of a three-node cluster under writes,
# TRIALS times, and reports the time to the first write that succeeds. About 20 s a trial.
# Usage: scripts/bench-failover.sh TRIALS DIR ENV-LABEL [OUT]    DIR must not exist; OUT defaults
#        to bench/results. HOST_FILE: the host manifest (scripts/bench-host.ps1).
set -euo pipefail
cd "$(dirname "$0")/.."
trials="${1:?TRIALS}"; dir="${2:?DIR}"; label="${3:?ENV-LABEL}"; out="${4:-bench/results}"
bin="${RUSTEGON_BIN_DIR:-target/release}"
scripts/bench-cluster.sh start 3 "$dir" >/dev/null
trap 'scripts/bench-cluster.sh stop "$dir"' EXIT
dir="$(cd "$dir" && (pwd -W 2>/dev/null || pwd))"
RUSTEGON_BENCH_URI="$(cat "$dir/uri")"; export RUSTEGON_BENCH_URI
cluster() { "$bin/rustegon" cluster --host 127.0.0.1 --port "1770$1" --http-port "1778$1" --ca "$dir/ca/ca.crt" \
  --user admin --password-file "$dir/admin.pw" "${@:2}"; }
for t in $(seq 1 "$trials"); do
  leader="$(cluster 1 status | python -c '
import json, sys
def leaders(v):
    if isinstance(v, dict):
        if v.get("leader") is True: yield v["nodeId"]
        for x in v.values(): yield from leaders(x)
    elif isinstance(v, list):
        for x in v: yield from leaders(x)
print(*{i for line in sys.stdin if line.strip() for i in leaders(json.loads(line))})')"
  [[ "$leader" =~ ^[123]$ ]] || { echo "trial $t: no single leader: '$leader'" >&2; exit 1; }
  "$bin/rustegon-bench" server --workload bench/workloads/bm-fail-01.toml --dir . \
    --out "$dir/runs" --env "$label" --label "t$t" --commit "$(git rev-parse --short=8 HEAD)" \
    ${HOST_FILE:+--host-file "$HOST_FILE"} >"$dir/run-$t.out" 2>&1 &
  run=$!
  sleep 8
  scripts/bench-cluster.sh kill "$dir" "$leader"
  wait "$run" || { cat "$dir/run-$t.out" >&2; exit 1; }
  scripts/bench-cluster.sh restart "$dir" "$leader"
  survivor=$((leader % 3 + 1))
  for _ in $(seq 1 60); do cluster "$survivor" wait-healthy >/dev/null 2>&1 && break; sleep 1; done
done
python - "$dir/runs" "$out" "$label" "$trials" <<'P'
import datetime, glob, json, math, sys
runs, out, label, trials = sys.argv[1:]
docs = [json.load(open(f, encoding="utf-8")) for f in glob.glob(runs + "/*.json")]
if len(docs) != int(trials):
    sys.exit(f"{len(docs)} results of {trials}")
phases = [d["result"]["measured"] for d in docs]
times = sorted(p["longest_gap_seconds"] for p in phases)
# A kill outside the measured phase would show as a trial without a gap.
if times[0] < 0.2:
    sys.exit(f"a trial saw no failover: {times[0]:.3f} s")
rank = lambda q: times[max(math.ceil(q * len(times)) - 1, 0)]
result = {"workload": docs[0]["result"]["workload"], "trials": len(times), "failover_seconds": times,
          "p50": rank(0.5), "p99": rank(0.99), "slowest_write_seconds": [p["latency"]["max"] / 1e6 for p in phases],
          "errors": [p["errors"] for p in phases if p["errors"]]}
path = f"{out}/{datetime.date.today()}-bm-fail-01-{len(times)}t-{label}.json"
with open(path, "x", encoding="utf-8") as f:
    json.dump({"environment": docs[0]["environment"], "result": result}, f, indent=2)
print(path, "failover s:", [round(t, 2) for t in times], "slowest write s:", result["slowest_write_seconds"], "errors:", result["errors"])
P
