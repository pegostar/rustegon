#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# One or three local nodes for `rustegon-bench server` (performance-benchmarks.md §2a): a
# shake-down on one host, not a reference environment. Default settings but for the ports.
# Usage: scripts/bench-cluster.sh start 1|3 DIR [--set SECTION.KEY=VALUE]…   prints the export of
#                                                         RUSTEGON_BENCH_URI (also in DIR/uri)
#        scripts/bench-cluster.sh stop DIR                 stops the nodes; DIR is kept
#        scripts/bench-cluster.sh kill|restart DIR ID      kills one node of three; starts it again
# Binaries from RUSTEGON_BIN_DIR (default target/release). One node is plain text (ADR-034);
# three are a cluster with TLS under a CA of their own, ports 17701…3 (gRPC), 17781…3 (HTTP),
# 17711…3 (peers).
set -euo pipefail
cmd="${1:-}"; root="$(cd "$(dirname "$0")/.." && pwd)"
bin="${RUSTEGON_BIN_DIR:-$root/target/release}"
native() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }
case "$cmd" in
  stop)
    dir="${2:?DIR}"
    for pid in $(cat "$dir"/pid.* 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
    rm -f "$dir"/pid.*
    ;;
  kill)
    dir="${2:?DIR}"; id="${3:?ID}"
    # By the Windows process id there: a kill of MSYS asks first, taskkill /F does not.
    if [[ -r "/proc/$(cat "$dir/pid.$id")/winpid" ]]; then
      taskkill //F //PID "$(cat "/proc/$(cat "$dir/pid.$id")/winpid")" >/dev/null
    else
      kill -9 "$(cat "$dir/pid.$id")"
    fi
    ;;
  restart)
    dir="${2:?DIR}"; id="${3:?ID}"
    mapfile -d '' -t line < "$dir/cmd.$id"
    "${line[@]}" >>"$dir/n$id.out" 2>&1 &
    echo $! > "$dir/pid.$id"
    ;;
  start)
    nodes="${2:?1 or 3}"; dir="${3:?DIR}"; shift 3
    [[ ! -e "$dir" ]] || { echo "$dir exists: a run never reuses a store" >&2; exit 2; }
    mkdir -p "$dir"; dir="$(native "$dir")"
    pw="$(openssl rand -hex 14)Qz"; printf '%s' "$pw" > "$dir/admin.pw"
    if [[ "$nodes" == 1 ]]; then
      "$bin/rustegon" init --data-dir "$dir/n1" --grpc-port 17701 --http-port 17781 \
        --admin-password-file "$dir/admin.pw" --non-interactive >"$dir/init.log" 2>&1
      "$bin/rustegond" --config "$dir/n1/rustegon.toml" --admin-password-file "$dir/admin.pw" \
        "$@" >"$dir/n1.out" 2>&1 &
      echo $! > "$dir/pid.1"
      uri="rustegon://admin:$pw@127.0.0.1:17701/bench"
    elif [[ "$nodes" == 3 ]]; then
      "$bin/rustegon" cert create-ca --out "$dir/ca" >"$dir/init.log" 2>&1
      for id in 1 2 3; do
        "$bin/rustegon" cert create-node --host 127.0.0.1 --name "node$id" --ca "$dir/ca" \
          --out "$dir/certs$id" >>"$dir/init.log" 2>&1
        peers=""
        for other in 1 2 3; do
          [[ "$other" == "$id" ]] || peers="$peers${peers:+,}$other=node$other@127.0.0.1:1771$other"
        done
        sets=()
        for s in "node.data_dir=$dir/n$id" "security.certs_dir=$dir/certs$id" security.tls=true \
          "listen.grpc=127.0.0.1:1770$id" "node.advertise=127.0.0.1:1770$id" \
          "listen.http=127.0.0.1:1778$id" cluster.enabled=true "cluster.node_id=$id" \
          "cluster.listen=127.0.0.1:1771$id" "cluster.peers=$peers"; do sets+=(--set "$s"); done
        line=("$bin/rustegond" --admin-password-file "$dir/admin.pw" "${sets[@]}" "$@")
        printf '%s\0' "${line[@]}" > "$dir/cmd.$id"
        "${line[@]}" >"$dir/n$id.out" 2>&1 &
        echo $! > "$dir/pid.$id"
      done
      ca="$(printf '%s' "$dir/ca/ca.crt" | sed 's/:/%3A/g; s/\\/%2F/g; s/\//%2F/g')"
      uri="rustegon://admin:$pw@127.0.0.1:17701,127.0.0.1:17702,127.0.0.1:17703/bench?tlsCaFile=$ca"
    else
      echo "1 or 3 nodes" >&2; exit 2
    fi
    for _ in $(seq 1 120); do
      # `|| true`: no match yet is not an error.
      up="$( (grep -l "rustegond ready" "$dir"/n?.out 2>/dev/null || true) | wc -l)"
      admin=1
      [[ "$nodes" == 1 ]] || admin="$( (grep -l "first administrator exists" "$dir"/n1/logs/*.log 2>/dev/null || true) | wc -l)"
      if [[ "$up" == "$nodes" && "$admin" -ge 1 ]]; then
        printf '%s' "$uri" > "$dir/uri"
        echo "export RUSTEGON_BENCH_URI='$uri'"
        exit 0
      fi
      sleep 1
    done
    echo "the nodes did not become ready: $dir/n*.out" >&2; exit 1
    ;;
  *) sed -n '5,13p' "$0" >&2; exit 2 ;;
esac
