#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The Rustegon Authors
#
# Known vulnerabilities in what Rustegon ships (NFR-SEC-002, PD-798): the server, the Rust,
# Node.js, .NET and Java drivers, the console. A high or critical one fails. Development-only npm
# packages are left out: they are not shipped.
# Usage: scripts/audit-deps.sh; needs the network. A missing toolchain is skipped with a message.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo audit
(cd drivers/rust && cargo audit)

if command -v npm >/dev/null 2>&1; then
  for dir in gui drivers/node; do
    echo "npm audit: $dir"
    (cd "$dir" && npm audit --package-lock-only --omit=dev --audit-level=high)
  done
else
  echo "npm audit SKIPPED (npm not installed)"
fi

if command -v dotnet >/dev/null 2>&1; then
  # The command exits 0 whatever it finds: its JSON tells.
  report="$(cd drivers/dotnet && dotnet restore >&2 \
    && dotnet list package --vulnerable --include-transitive --format json)"
  if grep -qiE '"severity": *"(high|critical)"' <<<"$report"; then
    echo "$report"; echo "dotnet: high or critical vulnerability" >&2; exit 1
  fi
  grep -q '"projects"' <<<"$report" || { echo "dotnet: no report" >&2; exit 1; }
  echo "dotnet: no high or critical vulnerability"
else
  echo "dotnet audit SKIPPED (dotnet not installed)"
fi

if command -v java >/dev/null 2>&1 && command -v node >/dev/null 2>&1; then
  report="$(cd drivers/java && sh ./gradlew -q :driver:dependencies --configuration runtimeClasspath)"
  node scripts/java-audit.mjs <<<"$report"
else
  echo "java audit SKIPPED (java or node not installed)"
fi
