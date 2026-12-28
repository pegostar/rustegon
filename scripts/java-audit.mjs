// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

// Known vulnerabilities in the Java driver's runtime dependencies (NFR-SEC-002, PD-798): asks
// osv.dev, which carries the GitHub advisories, for the resolved versions. High and critical ones
// fail. Usage: node scripts/java-audit.mjs < output of `gradlew :driver:dependencies`.
import { readFileSync } from 'node:fs';

const packages = new Map();
for (const [, name, asked, resolved] of readFileSync(0, 'utf8').matchAll(
  /([\w.-]+:[\w.-]+):([\w.-]+)(?: -> ([\w.-]+))?/g,
)) {
  packages.set(name, resolved ?? asked);
}
if (packages.size === 0) throw new Error('no dependencies on standard input');

async function osv(path, body) {
  const response = await fetch(`https://api.osv.dev/v1/${path}`, {
    ...(body && { method: 'POST', body: JSON.stringify(body) }),
    signal: AbortSignal.timeout(30_000),
  });
  if (!response.ok) throw new Error(`osv.dev ${path}: ${response.status}`);
  return response.json();
}

const found = await osv('querybatch', {
  queries: [...packages].map(([name, version]) => ({ package: { ecosystem: 'Maven', name }, version })),
});
if (found.results?.length !== packages.size) throw new Error('osv.dev: unexpected answer');
let blocking = 0;
for (const [i, [name, version]] of [...packages].entries()) {
  for (const { id } of found.results[i].vulns ?? []) {
    const vulnerability = await osv(`vulns/${id}`);
    // Unknown severity blocks: a person looks at it.
    const severity = vulnerability.database_specific?.severity ?? 'UNKNOWN';
    if (!['LOW', 'MODERATE'].includes(severity)) blocking++;
    console.log(`${severity} ${name}:${version} ${id} ${vulnerability.summary ?? ''}`);
  }
}
console.log(`java audit: ${packages.size} packages, ${blocking} blocking`);
process.exitCode = blocking ? 1 : 0;
