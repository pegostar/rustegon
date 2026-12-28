#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# The long fault campaign (chaos-testing.md §4: 48 h before a release, 8 h weekly): the runs of
# scripts/chaos-linux.sh in turn, each with a seed of its own, in two lanes side by side, one
# with network faults and one with the others (so at most one run with virtual disks at a time).
# Usage: scripts/chaos-campaign.sh [HOURS] [SLICE_SECONDS]      (default 48 and 3600)
# OUT (default target/chaos-campaign) gets a log per run, the nodes' logs of a failed run and
# summary.tsv: start, run, seconds, seed, exit code. The first failure ends the campaign after
# the runs under way (exit 1, FAILED names the log); the same command resumes one that was
# interrupted, with the next seeds. A run lasts at most an hour: sessions end after 24 h.
# Not here: TC-CHAOS-020, which needs the six drivers' toolchains (scripts/chaos-drivers.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
hours="${1:-48}"; slice="${2:-3600}"; seed0="${SEED:-1}"
out="${OUT:-target/chaos-campaign}"; mkdir -p "$out"; rm -f "$out/FAILED"
end=$(( $(date +%s) + $(awk "BEGIN { print int($hours * 3600) }") ))

# lane NAME FIRST_SEED RUN…
lane() {
  local name="$1" first="$2"; shift 2
  local runs=("$@") n
  n="$(find "$out" -name "$name-*.log" | wc -l)"
  while [[ ! -e "$out/FAILED" ]]; do
    local left=$(( end - $(date +%s) ))
    (( left > 0 )) || break
    local run="${runs[n % ${#runs[@]}]}" seed=$(( first + n )) rc=0
    local secs=$(( left < slice ? (left < 60 ? 60 : left) : slice ))
    n=$(( n + 1 ))
    local log start
    log="$out/$name-$(printf %04d "$n")-$run.log"; start="$(date -u +%FT%TZ)"
    OUT="$out/nodes" MEMORY="${MEMORY:-10g}" scripts/chaos-linux.sh "$run" "$secs" "$seed" >"$log" 2>&1 || rc=$?
    printf '%s\t%s\t%s\t%s\t%s\n' "$start" "$run" "$secs" "$seed" "$rc" >>"$out/summary.tsv"
    if (( rc != 0 )); then echo "$log" >"$out/FAILED"; fi
  done
}
lane net "$seed0" registers elle &
lane other $(( seed0 + 100000 )) disks memory slow xdc reads clock &
wait
if [[ -e "$out/FAILED" ]]; then echo "FAILED: $(cat "$out/FAILED")" >&2; exit 1; fi
echo "PASSED $(date -u +%FT%TZ)" | tee -a "$out/summary.tsv"
