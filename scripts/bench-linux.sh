#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# `rustegon-bench server` against one node in a Linux container, node and load generator side by
# side (performance-benchmarks.md §2a; label dev-docker-linux-x64, provisional). It exists to
# compare counts of glibc arenas: the node's own, others, glibc's default (DEC-072, DEC-075).
# Usage: scripts/bench-linux.sh "WORKLOAD:RATE:ARENAS:LABEL ..."
#   WORKLOAD  a file of bench/workloads without .toml; RATE replaces its rate
#   ARENAS    own (the node as shipped) | a number | default (glibc's own; both by scripts/arenas.c)
# NODE_ARGS goes to the node, e.g. "--set rate_limit.request_per_ip_per_sec=0": by default a
# node serves one address 2 000 requests a second and refuses the rest (RGN-4003).
# One run at a time, a new store each. Results in OUT/results (default target/bench-linux), the
# node's output, logs and /proc status of each run beside them: copy the results to
# bench/results from a clean commit.
set -euo pipefail
cd "$(dirname "$0")/.."
runs="${1:?runs}"
out="${OUT:-target/bench-linux}"; mkdir -p "$out"
winpath() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }

MSYS_NO_PATHCONV=1 docker run --rm --init --memory "${MEMORY:-12g}" \
  -v "$(winpath .):/src:ro" -v "$(winpath "$out"):/out" -w /src \
  -v rustegon-chaos-target:/tmp/target -v rustegon-chaos-registry:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/tmp/target -e CARGO_BUILD_JOBS="${JOBS:-12}" \
  -e RUNS="$runs" -e NODE_ARGS="${NODE_ARGS:-}" -e COMMIT="$(git rev-parse --short=8 HEAD)" \
  rust:1-bookworm bash -euo pipefail -c '
    rustup toolchain install >/dev/null 2>&1
    cargo build --locked --release -p rustegond -p rustegon-cli -p rustegon-bench
    cc -shared -fPIC -o /tmp/arenas.so scripts/arenas.c
    export RUSTEGON_BIN_DIR=/tmp/target/release
    mkdir -p /tmp/bench /out/results
    for run in $RUNS; do
      IFS=: read -r wl rate arenas label <<<"$run"
      tag="$wl-1n-${rate}ps-arenas-$arenas-$label"; dir="/tmp/bench/$tag"; ev="/out/$tag"; mkdir -p "$ev"
      sed -E "s/^rate = .*/rate = $rate/" "bench/workloads/$wl.toml" > "/tmp/bench/$tag.toml"
      echo "== $tag start $(date -u +%T)"
      preload=""; [[ "$arenas" == own ]] || preload=/tmp/arenas.so
      ARENAS="$arenas" ARENAS_LOG="$ev/arenas.txt" LD_PRELOAD="$preload" scripts/bench-cluster.sh start 1 "$dir" $NODE_ARGS >"$ev/start.out" 2>&1
      # The variant is what the node did, not what was asked.
      [[ "$arenas" == own || "$(sort -u "$ev/arenas.txt")" == taken ]]
      rc=0
      RUSTEGON_BENCH_URI="$(cat "$dir/uri")" "$RUSTEGON_BIN_DIR/rustegon-bench" server \
        --workload "/tmp/bench/$tag.toml" --dir . --out /out/results --env dev-docker-linux-x64 \
        --commit "$COMMIT" --label "1n-${rate}ps-arenas-$arenas-$label" \
        --notes "one node and the load generator in one container (Docker Desktop, WSL2, $(nproc) CPUs, memory limit of the container), store on the container file system; glibc arenas: $arenas; rate $rate/s; node arguments: ${NODE_ARGS:-none}" \
        >"$ev/bench.out" 2>"$ev/bench.err" || rc=$?
      grep -E "^(VmHWM|VmRSS|RssAnon|Threads)" "/proc/$(cat "$dir/pid.1")/status" > "$ev/status.txt"
      scripts/bench-cluster.sh stop "$dir"; sleep 3
      cp "$dir/n1.out" "$ev/"; cp -r "$dir/n1/logs" "$ev/logs" 2>/dev/null || true
      rm -rf "$dir"
      echo "== $tag end $(date -u +%T) rc=$rc $(cat "$ev/bench.out") $(tr "\n" " " < "$ev/status.txt")"
      [[ $rc == 0 ]]
    done'
