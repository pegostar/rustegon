#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# TC-CHAOS-020: the six drivers through faulty links against three real nodes, on this host.
# Usage: scripts/chaos-drivers.sh [SECONDS] [SEED]    (DRIVERS="go node" runs some of them)
#
# Each driver has a small program of the same behaviour. It connects to RUSTEGON_URI and, for
# CHAOS_SECS, four workers w = 0…3 run transactions with the driver's own retry helper: insert
# {_id: id} and {_id: id + 10^9} into `items` and add 1 to `n` of document CHAOS_BASE + w, for
# id = CHAOS_BASE + 100 + w, + 4, … A line per transaction says what the driver reported:
# `committed ID`, `unknown ID REASON` (commit outcome unknown) or `failed ID REASON`.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(pwd -W 2>/dev/null || pwd)"
exe=""; [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]] && exe=".exe"
drivers="${DRIVERS:-dotnet java node python go rust}"
out="target/chaos-drivers"; mkdir -p "$out"

build() {
  case "$1" in
    dotnet) dotnet build -c Release drivers/dotnet/tests/Rustegon.Driver.Chaos ;;
    java) (cd drivers/java && ./gradlew :samples:installDist) ;;
    node) (cd drivers/node && { [[ -d node_modules ]] || npm ci; }) ;;
    python) (cd drivers/python && { [[ -d .venv ]] || python -m venv .venv; } \
      && "$(ls .venv/bin/python .venv/Scripts/python.exe 2>/dev/null | head -n1)" -m pip install -q -e .) ;;
    go) (cd drivers/go && go build -o "$root/$out/go-chaos$exe" ./internal/chaos) ;;
    rust) cargo build --locked --release --manifest-path drivers/rust/Cargo.toml --example chaos ;;
  esac
}
line() {
  case "$1" in
    dotnet) echo "dotnet|dotnet|$root/drivers/dotnet/tests/Rustegon.Driver.Chaos/bin/Release/net10.0/Rustegon.Driver.Chaos.dll" ;;
    java) echo "java|java|-cp|$root/drivers/java/samples/build/install/samples/lib/*|io.rustegon.samples.DriverChaos" ;;
    node) echo "node|node|$root/drivers/node/samples/chaos.ts" ;;
    python) echo "python|$root/drivers/python/$(cd drivers/python && ls .venv/bin/python .venv/Scripts/python.exe 2>/dev/null | head -n1)|$root/drivers/python/samples/chaos.py" ;;
    go) echo "go|$root/$out/go-chaos$exe" ;;
    rust) echo "rust|$root/drivers/rust/target/release/examples/chaos$exe" ;;
  esac
}
pids=()
for d in $drivers; do build "$d" >"$out/build-$d.log" 2>&1 & pids+=("$!"); done
failed=""
for d in $drivers; do
  wait "${pids[0]}" || { failed=1; echo "building $d failed: $out/build-$d.log" >&2; }
  pids=("${pids[@]:1}")
done
[[ -z "$failed" ]]

RGN_CHAOS_DRIVERS="$(for d in $drivers; do line "$d"; done)" \
  RGN_CHAOS_SECS="${1:-60}" RGN_CHAOS_SEED="${2:-1}" \
  cargo test --locked --release -p rustegond --test cluster tc_chaos_020 -- --ignored --nocapture
