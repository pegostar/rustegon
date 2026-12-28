#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# TC-INS-017 and TC-INS-006 (FR-INS-002, AC-INS-002, ADR-036, PD-221, PD-780): the newest
# x86_64 DEB or RPM in a container of each distribution of AC-INS-002 booted with systemd as
# PID 1 (privileged; systemd is installed from the distribution's archive, so this needs
# network access). Checks that the install enables and starts rustegon.service as a
# `Type=notify` unit (active only once the node reported READY=1), that the console answers on
# 127.0.0.1:7780 with admin/admin flagged must-change, that the logs are in the journal and in
# /var/log/rustegon, that `systemd-analyze security` rates the unit at most 2.5 (TC-INS-006),
# that a stop is clean, and that removal disables the unit and keeps the configuration and
# data.
# Usage: scripts/package-systemd-test.sh [ubuntu2204|ubuntu2404|debian12|rocky9]...  (default: all)
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*" >&2; exit 1; }
step() { printf '\n== %s\n' "$*"; }

UBUNTU_2204=ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f
UBUNTU_2404=ubuntu:24.04@sha256:2198e4c65076e9cb0b3d695219df667c0e3b0072da64ca3c2648aca17dcecaf5
DEBIAN_12=debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
ROCKY_9=rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4
APT_BOOT='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv >/dev/null && exec /lib/systemd/systemd'
DNF_BOOT='dnf install -y -q systemd >/dev/null && exec /usr/lib/systemd/systemd'

deb="$(ls -t dist/rustegon-*-amd64.deb 2>/dev/null | head -n1)"
rpm="$(ls -t dist/rustegon-*-x86_64.rpm 2>/dev/null | head -n1)"
[[ -n "$deb" && -n "$rpm" ]] || fail "no DEB/RPM in dist/ (cargo xtask dist --target linux-x86_64 --packages)"
src="$(pwd -W 2>/dev/null || pwd)"
name="rustegon-systemd-test-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
run_in() { MSYS_NO_PATHCONV=1 docker exec "$name" bash -c "$1"; }
http() {
  run_in "exec 3<>/dev/tcp/127.0.0.1/7780; printf '%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s' '$1' '$2' ${#3} '$3' >&3; cat <&3"
}
journal() { run_in 'journalctl -u rustegon --no-pager | tail -50' || true; }

one() {
  local label="$1" image="$2" boot="$3" pkg="$4" install="$5" remove="$6" state=""
  step "$label: boot with systemd"
  docker rm -f "$name" >/dev/null 2>&1 || true
  MSYS_NO_PATHCONV=1 docker run -d --name "$name" --privileged --cgroupns=host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
    --mount "type=bind,src=$src,dst=/src,readonly" "$image" bash -c "$boot" >/dev/null
  for _ in $(seq 1 240); do
    state="$(run_in 'systemctl is-system-running 2>/dev/null' || true)"
    [[ "$state" == running || "$state" == degraded ]] && break
    sleep 1
  done
  [[ "$state" == running || "$state" == degraded ]] || fail "$label: systemd did not boot (state: ${state:-none})"

  step "$label: install $(basename "$pkg")"
  run_in "$install /src/$pkg"
  run_in 'systemctl is-enabled rustegon.service' | grep -qx enabled || fail "$label: unit not enabled"
  # Type=notify: `enable --now` returned once the node said READY=1, so it serves already.
  run_in 'systemctl show -p Type --value rustegon.service' | grep -qx notify || fail "$label: unit is not Type=notify"
  run_in 'systemctl is-active rustegon.service' | grep -qx active || { journal; fail "$label: unit not active"; }
  run_in 'rustegon health --ready >/dev/null 2>&1' || { journal; fail "$label: active but not ready"; }
  http GET /ui/ '' | head -n1 | grep -q ' 200' || fail "$label: console not served on /ui/"
  http POST /api/v1/auth/login '{"user":"admin","password":"admin","delivery":"token"}' \
    | grep -q '"mustChangePassword":true' || fail "$label: admin/admin is not flagged must-change"
  # AC-INS-002: logs in journald and in the log directory.
  run_in 'journalctl -u rustegon --no-pager | grep -q "rustegond ready"' || { journal; fail "$label: no ready line in the journal"; }
  run_in 'ls /var/log/rustegon/rustegon-*.log >/dev/null' || fail "$label: no log file in /var/log/rustegon"

  step "$label: TC-INS-006 hardening (systemd-analyze security)"
  local rating
  rating="$(run_in 'systemd-analyze security rustegon.service --no-pager 2>/dev/null | tail -n1')"
  echo "$rating"
  echo "$rating" | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+\.[0-9]+$/) { found = 1; exit !($i <= 2.5) } } END { if (!found) exit 1 }' \
    || fail "$label: exposure above 2.5 (or unreadable): $rating"

  step "$label: stop is clean, start serves again"
  run_in 'systemctl stop rustegon.service'
  run_in 'systemctl show -p Result --value rustegon.service' | grep -qx success || { journal; fail "$label: stop was not clean"; }
  run_in 'systemctl start rustegon.service' || { journal; fail "$label: restart failed"; }
  run_in 'rustegon health --ready >/dev/null 2>&1' || fail "$label: not ready after the restart"

  step "$label: remove disables the unit, keeps configuration and data"
  run_in "$remove rustegon"
  ! run_in 'systemctl is-enabled rustegon.service 2>/dev/null' | grep -qx enabled || fail "$label: unit still enabled"
  run_in 'test -f /etc/rustegon/rustegon.toml && test -d /var/lib/rustegon/store' || fail "$label: configuration or data removed"

  step "$label: reinstall enables and starts it again (PD-222)"
  run_in "$install /src/$pkg"
  run_in 'systemctl is-enabled rustegon.service' | grep -qx enabled || fail "$label: unit not re-enabled"
  run_in 'systemctl is-active rustegon.service' | grep -qx active || { journal; fail "$label: unit not active after the reinstall"; }
  docker rm -f "$name" >/dev/null 2>&1 || true
  echo "systemd package test passed: $label, $(basename "$pkg")"
}

[[ $# -gt 0 ]] || set -- ubuntu2204 ubuntu2404 debian12 rocky9
for target in "$@"; do
  case "$target" in
    ubuntu2204) one "ubuntu:22.04" "$UBUNTU_2204" "$APT_BOOT" "$deb" 'dpkg -i' 'dpkg -r' ;;
    ubuntu2404) one "ubuntu:24.04" "$UBUNTU_2404" "$APT_BOOT" "$deb" 'dpkg -i' 'dpkg -r' ;;
    debian12) one "debian:12" "$DEBIAN_12" "$APT_BOOT" "$deb" 'dpkg -i' 'dpkg -r' ;;
    rocky9) one "rockylinux:9" "$ROCKY_9" "$DNF_BOOT" "$rpm" "dnf install -y --disablerepo=* " "dnf remove -y --disablerepo=* " ;;
    *) echo "usage: scripts/package-systemd-test.sh [ubuntu2204|ubuntu2404|debian12|rocky9]..." >&2; exit 2 ;;
  esac
done
