#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# Fault campaigns that need Linux (chaos-testing.md §6), in a container of their own: process
# pauses, per-node clock skew (libfaketime), packet loss and delay (tc). Real `rustegond`
# processes and the checkers of `bins/rustegond/tests/cluster.rs`, release build.
# Usage: scripts/chaos-linux.sh clock | slow | reads | xdc | memory | registers|disks|elle [SECONDS] [SEED]
#   clock      TC-CHAOS-007, a node whose clock leaves the bound
#   slow       TC-CHAOS-009, the leases of a node with a slow disk leave and return; privileged
#   reads      TC-CHAOS-010, the disk of a leaseholder fails every read; privileged
#   xdc        TC-CHAOS-018, the link of an XDC stream is cut for SECONDS
#   memory     TC-CHAOS-019, every node in a cgroup below the sum of its bounds; privileged
#   registers  three nodes, WGL and Elle over registers (TC-CHAOS-001…006, 008)
#   disks      three nodes, each on a disk of its own that slows down, fills up, fails its writes
#              or reads, or loses what was not synced (TC-CHAOS-009…012, 014); privileged container
#   elle       five nodes, serializable transactions (AC-TXN-001; 3600 s for the criterion)
# ARENAS (a number or `default`) replaces the nodes' count of glibc arenas (scripts/arenas.c).
# RGN_CHAOS_FAULTS and RGN_CHAOS_INTERVAL_SECS choose the faults and their pace. After a failure
# the nodes' logs are in OUT (default target/chaos-linux), in a directory named after the time.
set -euo pipefail
cd "$(dirname "$0")/.."

run="${1:-}"; secs="${2:-300}"; seed="${3:-1}"
kinds="kill,kill-leader,partition,flap,majority,bridge,pause,pause-leader,skew,loss,loss-all"
privileged=()
case "$run" in
  clock) test=tc_chaos_007 ;;
  slow) test=tc_chaos_009_leases; privileged=(--privileged -e RGN_CHAOS_DISKS=1) ;;
  reads) test=tc_chaos_010; privileged=(--privileged -e RGN_CHAOS_DISKS=1) ;;
  xdc) test=tc_chaos_018 ;;
  memory) test=tc_chaos_019; privileged=(--privileged) ;;
  registers) test=tc_chaos_m5 ;;
  disks) test=tc_chaos_m5; kinds="slow-disk,full-disk,write-errors,read-errors,power-loss,kill"
    privileged=(--privileged -e RGN_CHAOS_DISKS=1) ;;
  elle) test=ac_txn_001_five ;;
  *) echo "usage: scripts/chaos-linux.sh clock | slow | reads | xdc | memory | registers|disks|elle [SECONDS] [SEED]" >&2; exit 2 ;;
esac
out="${OUT:-target/chaos-linux}"; mkdir -p "$out"
# Git Bash on Windows needs Windows paths for the volumes and no MSYS path rewriting.
winpath() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }

# --init reaps the processes the tests kill; NET_ADMIN is for tc, on the container's own lo.
MSYS_NO_PATHCONV=1 docker run --rm --init --cap-add NET_ADMIN "${privileged[@]}" --memory "${MEMORY:-12g}" \
  -v "$(winpath .):/src:ro" -v "$(winpath "$out"):/out" -w /src \
  -v rustegon-chaos-target:/tmp/target -v rustegon-chaos-registry:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/tmp/target -e CARGO_BUILD_JOBS="${JOBS:-12}" \
  -e RGN_CHAOS_SECS="$secs" -e RGN_ELLE_SECS="$secs" -e RGN_CHAOS_SEED="$seed" \
  -e RGN_CHAOS_INTERVAL_SECS="${RGN_CHAOS_INTERVAL_SECS:-10}" \
  -e ARENAS="${ARENAS:-}" -e RGN_CHAOS_MEMORY_MB -e RGN_CHAOS_LOADS \
  -e RGN_CHAOS_FAULTS="${RGN_CHAOS_FAULTS:-$kinds}" -e TEST="$test" -e RUN="$run-$seed" \
  rust:1-bookworm bash -euo pipefail -c '
    (apt-get update && apt-get install -y iproute2 faketime dmsetup e2fsprogs) >/dev/null 2>&1
    rustup toolchain install >/dev/null 2>&1
    export RGN_CHAOS_FAKETIME="$(find /usr/lib -name libfaketime.so.1)" TMPDIR=/tmp/chaos
    [[ -n "$RGN_CHAOS_FAKETIME" ]]; mkdir -p "$TMPDIR"
    rc=0
    if [[ -n "$ARENAS" ]]; then
      cc -shared -fPIC -o /tmp/arenas.so scripts/arenas.c
      # The harness preloads this list into every node, and nothing else.
      export ARENAS_LOG=/tmp/arenas.txt RGN_CHAOS_FAKETIME="/tmp/arenas.so:$RGN_CHAOS_FAKETIME"
    fi
    cargo test --locked --release -p rustegond --test cluster "$TEST" -- --ignored --nocapture || rc=$?
    if [[ -n "$ARENAS" ]]; then
      echo "arenas $ARENAS: $(sort "$ARENAS_LOG" | uniq -c | tr "\n" " ")"
      # The variant is what the nodes did, not what was asked.
      [[ "$(sort -u "$ARENAS_LOG")" == taken ]]
    fi
    if [[ $rc != 0 ]]; then
      kept="/out/$RUN-$(date -u +%Y%m%dT%H%M%S)"; mkdir -p "$kept"
      (cd "$TMPDIR" && find . -name "*.log" -path "*/data/logs/*" -exec cp --parents {} "$kept" \;)
    fi
    exit $rc'
