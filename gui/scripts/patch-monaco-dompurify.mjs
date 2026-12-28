// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

// monaco-editor ships its own copy of DOMPurify and never loads the npm dependency it declares,
// so an `overrides` entry alone would quiet `npm audit` and ship the vulnerable code (PD-798,
// NFR-SEC-002). Remove this script once a monaco-editor release embeds a fixed version.
import { copyFileSync, existsSync } from 'node:fs';

const from = 'node_modules/dompurify/dist/purify.es.mjs';
const to = 'node_modules/monaco-editor/esm/vs/base/browser/dompurify/dompurify.js';
if (!existsSync(to)) {
  throw new Error(`${to} is gone: monaco-editor changed, review this patch`);
}
copyFileSync(from, to);
