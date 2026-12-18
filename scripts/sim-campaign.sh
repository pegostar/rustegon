#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# M5 simulation campaign (development-phases.md M5 exit "simulation 10^4 seeds clean";
# FR-REP-001, TC-REP-001...009/016, AC-REP-001; docs/testing/chaos-testing.md §6). Runs the
# release `rustegon-sim` CLI over every M5 configuration of crates/rustegon-sim/tests/workload.rs
# (three Raft replicas, register and bank, failover, snapshots, membership, leader transfer,
# whole-disk loss, leases) at the isolation levels each one is tested at, for the same seed range
# in every configuration x level, in chunks of CHUNK seeds run by JOBS parallel workers.
#
# Resumable: every finished chunk is a line of DIR/chunks.tsv (config, isolation, first seed,
# seeds, seconds, status, end epoch); rerunning with the same --out skips the chunks that passed
# (the commit must be the same). On the first failure no new chunk starts, the FAIL lines of the
# simulator (each with its `reproduce:` command) are printed, and the exit status is 1; a chunk
# that crashed without a FAIL line is rerun seed by seed to name the failing seed.
#
# Usage:
#   scripts/sim-campaign.sh [--start S] [--seeds N] [--chunk C] [--jobs J] [--out DIR]
#                           [--only NAME] [--list]
#   defaults: --start 1 --seeds 10000 --chunk 100 --jobs (cores - 2) --out target/sim-campaign/m5
# Output: DIR/summary.txt (header, one line per chunk as it ends, final verdict), DIR/chunks.tsv,
# DIR/chunk-*.log for failed chunks only.
set -uo pipefail
cd "$(dirname "$0")/.."

# name | isolation levels | flags (each line is one test of tests/workload.rs, same names
# without the tc_ prefix) | seconds per seed of one release process on the dev host (2026-12-02,
# 5 seeds per configuration and level, one process at a time), used only for the estimate.
# Parallel processes do not scale on that host (24 cores, Windows 11): 20 seeds of every line
# took 80-95 s of wall time at 8, 12 and 22 jobs alike, 1.5 times faster than one process, so
# the estimate divides by SPEEDUP, not by the jobs. Remeasure both on another host.
# The multi-range-* costs (M6 wave 1, PD-491) were measured on a debug build (2026-12-05, 200
# and 10 seeds, 0.42 and 0.80 s per seed): an upper bound until remeasured in release. Their
# tests are in crates/rustegon-sim/tests/multi_range.rs.
SPEEDUP=1.5
# Panics printed by raft-rs on a simulated crash ("simulated crash: file system halted") are
# part of the fault injection: only a FAIL line or a non-zero exit is a failure.
CONFIGS='
three-replicas|serializable snapshot read-committed|--workload rw-register --raft --replicas 3|0.17
three-replicas-faults|serializable snapshot read-committed|--workload rw-register-faults --raft --replicas 3|0.15
rep-001-failover|serializable snapshot read-committed|--workload rw-register-faults --raft --replicas 3 --failover|0.15
rep-002-bank-failover|serializable snapshot|--workload rw-register-faults --raft --replicas 3 --failover --bank|0.18
rep-004-snapshot|serializable snapshot read-committed|--workload rw-register-faults --raft --replicas 3 --failover --snapshot|0.15
rep-007-bank-snapshot|serializable|--workload rw-register-faults --raft --replicas 3 --bank --snapshot|0.21
rep-003-membership|serializable snapshot read-committed|--workload rw-register-faults --raft --replicas 3 --failover --membership|0.17
rep-003-bank-membership|serializable snapshot|--workload rw-register-faults --raft --replicas 3 --bank --membership|0.20
rep-008-transfer|serializable snapshot read-committed|--workload rw-register-faults --raft --replicas 3 --failover --transfer|0.15
rep-008-bank-transfer|serializable snapshot|--workload rw-register-faults --raft --replicas 3 --bank --transfer|0.20
rep-009-membership-snapshot|serializable snapshot read-committed|--workload rw-register-faults --raft --replicas 3 --failover --membership --snapshot|0.14
ac-rep-001-disk-loss|serializable snapshot read-committed|--workload rw-register-faults --raft --replicas 3 --failover --snapshot --disk-loss|0.16
ac-rep-001-bank-disk-loss|serializable snapshot|--workload rw-register-faults --raft --replicas 3 --failover --snapshot --bank --disk-loss|0.17
rep-016-leases|serializable|--workload rw-register-faults --raft --replicas 3 --failover --leases|0.21
rep-008-transfer-leases|serializable snapshot read-committed|--workload rw-register-faults --raft --replicas 3 --failover --transfer --leases|0.18
rep-006-bank-transfer-leases|serializable|--workload rw-register-faults --raft --replicas 3 --failover --transfer --leases --bank|0.23
multi-range-faults|serializable snapshot|--workload multi-range-faults --cross-range|0.42
multi-range-5-nodes-faults|serializable|--workload multi-range-faults --nodes 5 --ranges 8 --txns 160 --cross-range|0.80
'

start=1 seeds=10000 chunk=100 jobs=$(( $(nproc 2>/dev/null || echo 4) - 2 )) out="" only="" list=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --start) start="$2"; shift 2 ;;
    --seeds) seeds="$2"; shift 2 ;;
    --chunk) chunk="$2"; shift 2 ;;
    --jobs) jobs="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --only) only="$2"; shift 2 ;;
    --list) list=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
(( jobs < 1 )) && jobs=1
out="${out:-target/sim-campaign/m5}"
configs=$(grep -v '^$' <<<"$CONFIGS" | if [[ -n "$only" ]]; then grep "^$only|"; else cat; fi)
[[ -z "$configs" ]] && { echo "no configuration named $only" >&2; exit 2; }

# Work units, one per line: name isolation first-seed count (the flags are looked up by name).
units() {
  local name isos flags cost iso s
  while IFS='|' read -r name isos flags cost; do
    for iso in $isos; do
      for (( s = start; s < start + seeds; s += chunk )); do
        echo "$name $iso $s $(( s + chunk <= start + seeds ? chunk : start + seeds - s ))"
      done
    done
  done <<<"$configs"
}
flags_of() { grep "^$1|" <<<"$configs" | cut -d'|' -f3; }

if (( list )); then units; exit 0; fi

if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo "working tree has uncommitted changes: a campaign must name an exact commit" >&2
  exit 2
fi
commit="$(git rev-parse --short HEAD)"
mkdir -p "$out"
if [[ -f "$out/summary.txt" ]]; then
  prev=$(sed -n 's/^commit=\([^ ]*\).*/\1/p' "$out/summary.txt" | head -1)
  [[ "$prev" != "$commit" ]] && { echo "$out was run on $prev, HEAD is $commit: use another --out" >&2; exit 2; }
fi
rm -f "$out/STOP"
touch "$out/chunks.tsv"

cargo build --release --locked -p rustegon-sim --bin rustegon-sim >"$out/build.log" 2>&1 || {
  echo "release build failed, see $out/build.log" >&2; exit 2; }
sim=target/release/rustegon-sim

total_units=$(units | wc -l)
done_units=$(awk '$6 == "pass"' "$out/chunks.tsv" | wc -l)
# Estimate: measured seconds per seed x seeds x levels, over SPEEDUP, for the units left.
estimate=$(while IFS='|' read -r name isos flags cost; do
  n=$(wc -w <<<"$isos")
  left=$(( n * seeds - $(awk -v c="$name" '$1 == c && $6 == "pass" {s += $4} END {print s + 0}' "$out/chunks.tsv") ))
  awk -v c="$cost" -v l="$left" 'BEGIN { printf "%f\n", c * l }'
done <<<"$configs" | awk -v s="$SPEEDUP" '{ t += $1 } END { printf "%.1f", t / s / 3600 }')
{
  echo "commit=$commit start=$start seeds=$seeds chunk=$chunk jobs=$jobs only=${only:-all}"
  echo "started_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) units=$total_units already_passed=$done_units estimate_h=$estimate"
} >>"$out/summary.txt"
echo "sim campaign: commit $commit, seeds $start..$(( start + seeds - 1 )) in each of $(wc -l <<<"$configs") configurations x levels, $total_units chunks ($done_units already passed), $jobs jobs, output $out"
echo "estimated duration: about $estimate h on the dev host (per-seed costs in the script header)"

# The seed of a chunk that failed without a FAIL line (a panic): rerun its seeds one by one.
bisect() {
  local name=$1 iso=$2 first=$3 count=$4 s
  for (( s = first; s < first + count; s++ )); do
    # shellcheck disable=SC2046 # the flags are words
    if ! "$sim" $(flags_of "$name") --isolation "$iso" --seed "$s" >/dev/null 2>&1; then
      echo "  reproduce: cargo run --release -p rustegon-sim -- $(flags_of "$name") --isolation $iso --seed $s"
      return
    fi
  done
  echo "  no single seed of $first..$(( first + count - 1 )) fails alone: rerun the chunk"
}

run_worker() {
  local w=$1 i=0 name iso first count t0 t1 status log
  while read -r name iso first count; do
    (( i++ % jobs == w )) || continue
    [[ -f "$out/STOP" ]] && return 1
    grep -q "^$name $iso $first $count [0-9]* pass" "$out/chunks.tsv" && continue
    log="$out/chunk-$name-$iso-$first.log"
    t0=$(date +%s)
    # shellcheck disable=SC2046 # the flags are words
    if "$sim" $(flags_of "$name") --isolation "$iso" --start-seed "$first" --seeds "$count" >"$log" 2>&1; then
      status=pass
    else
      status=FAIL
    fi
    t1=$(date +%s)
    echo "$name $iso $first $count $(( t1 - t0 )) $status $t1" >>"$out/chunks.tsv"
    echo "$(date -u +%H:%M:%SZ) $status $name $iso seeds $first..$(( first + count - 1 )) in $(( t1 - t0 )) s" >>"$out/summary.txt"
    if [[ $status == FAIL ]]; then
      touch "$out/STOP"
      {
        echo "FAILED: $name $iso seeds $first..$(( first + count - 1 )), log $log"
        if grep -q "reproduce:" "$log"; then grep -A20 "^FAIL" "$log" | head -40; else bisect "$name" "$iso" "$first" "$count"; fi
      } | tee -a "$out/summary.txt" >&2
      return 1
    fi
    rm -f "$log"
  done < <(units)
}

pids=()
for (( w = 0; w < jobs; w++ )); do run_worker "$w" & pids+=($!); done
failed=0
for pid in "${pids[@]}"; do wait "$pid" || failed=1; done

passed=$(awk '$6 == "pass"' "$out/chunks.tsv" | sort -u | wc -l)
{
  echo "finished_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) chunks_passed=$passed/$total_units"
  if (( failed )); then echo "FAILED (see above); fix, then start a new --out on the new commit"
  elif (( passed == total_units )); then echo "PASSED: every seed of $start..$(( start + seeds - 1 )) clean in every configuration and level"
  else echo "INCOMPLETE: rerun the same command to resume"; failed=1; fi
} >>"$out/summary.txt"
tail -3 "$out/summary.txt"
exit "$failed"
