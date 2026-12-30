#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# BM-REP-01: replication lag of the followers of a three-node cluster under BM-INS-01, sampled
# every 0.2 s from /metrics of every node (rustegon_range_replication_lag_seconds: a node reports
# the followers of the ranges it leads). Target: p99 <= 100 ms. The warm-up is sampled too.
# Usage: scripts/bench-replag.sh SECONDS DIR ENV-LABEL [OUT]    DIR must not exist; OUT defaults
#        to bench/results. HOST_FILE: the host manifest (scripts/bench-host.ps1).
set -euo pipefail
cd "$(dirname "$0")/.."
seconds="${1:?SECONDS}"; dir="${2:?DIR}"; label="${3:?ENV-LABEL}"; out="${4:-bench/results}"
bin="${RUSTEGON_BIN_DIR:-target/release}"
scripts/bench-cluster.sh start 3 "$dir" --set rate_limit.request_per_ip_per_sec=0 >/dev/null
trap 'scripts/bench-cluster.sh stop "$dir"' EXIT
dir="$(cd "$dir" && (pwd -W 2>/dev/null || pwd))"
RUSTEGON_BENCH_URI="$(cat "$dir/uri")"; export RUSTEGON_BENCH_URI
"$bin/rustegon" apikey --host 127.0.0.1 --port 17701 --ca "$dir/ca/ca.crt" --user admin \
  --password-file "$dir/admin.pw" create --description bench-scrape --secret-file "$dir/key" >/dev/null
sed -E "s/^seconds = .*/seconds = $seconds/; s/^warmup_seconds = .*/warmup_seconds = 10/" \
  bench/workloads/bm-ins-01.toml > "$dir/load.toml"
"$bin/rustegon-bench" server --workload "$dir/load.toml" --dir . --out "$dir/runs" \
  --env "$label" --commit "$(git rev-parse --short=8 HEAD)" \
  ${HOST_FILE:+--host-file "$HOST_FILE"} >"$dir/run.out" 2>&1 &
run=$!
python - "$dir" "$out" "$label" <<'P' &
import datetime, glob, json, math, os, ssl, sys, time, urllib.request
dir, out, label = sys.argv[1:]
tls = ssl.create_default_context(cafile=dir + "/ca/ca.crt")
key = open(dir + "/key").read().strip()
lags, entries, failed = [], [], 0
while not os.path.exists(dir + "/load-ended"):
    for node in (1, 2, 3):
        ask = urllib.request.Request(f"https://127.0.0.1:1778{node}/metrics",
                                     headers={"Authorization": "ApiKey " + key})
        try:
            text = urllib.request.urlopen(ask, context=tls, timeout=5).read().decode()
        except OSError:
            failed += 1
            continue
        for name, into in (("lag_seconds", lags), ("match_lag_entries", entries)):
            into += [float(line.rsplit(" ", 1)[1]) for line in text.splitlines()
                     if line.startswith(f"rustegon_range_replication_{name}{{")]
    time.sleep(0.2)
load = json.load(open(glob.glob(dir + "/runs/*.json")[0], encoding="utf-8"))
if not lags:
    sys.exit(f"no sample of the lag ({failed} scrapes failed)")
lags.sort()
rank = lambda q: lags[max(math.ceil(q * len(lags)) - 1, 0)]
result = {"load": load["result"], "samples": len(lags), "failed_scrapes": failed,
          "lag_seconds": {"p50": rank(0.5), "p95": rank(0.95), "p99": rank(0.99), "max": lags[-1]},
          "match_lag_entries": {"nonzero_samples": sum(e > 0 for e in entries), "max": max(entries)}}
path = f"{out}/{datetime.date.today()}-bm-rep-01-{label}.json"
with open(path, "x", encoding="utf-8") as f:
    json.dump({"environment": load["environment"], "result": result}, f, indent=2)
print(path, result["lag_seconds"], result["match_lag_entries"], "samples", len(lags), "failed scrapes", failed,
      "docs/s", round(load["result"]["measured"]["ops_per_sec"], 1), load["result"]["measured"]["errors"])
P
sampler=$!
rc=0; wait "$run" || rc=$?
[[ $rc == 0 ]] || { cat "$dir/run.out" >&2; kill "$sampler"; exit "$rc"; }
touch "$dir/load-ended"
wait "$sampler"
