// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { InvalidArgumentError, RustegonClient, type RDocument } from '../../src/index.ts';

void test('TC-DRV-NODE-017 importDocuments refuses batchBytes 0 and 4194305 before any RPC (FR-BLK-002, PD-328)', async () => {
  // No server listens there: an RPC attempt would fail with UnavailableError, not InvalidArgumentError.
  await using client = new RustegonClient({ hosts: ['127.0.0.1:1'], tls: false });
  const items = client.db('d').collection('c');
  let pulled = false;
  const docs = (function* (): Generator<RDocument> {
    pulled = true;
    yield { _id: 1n };
  })();
  for (const batchBytes of [0, 4_194_305, 1.5]) {
    await assert.rejects(items.importDocuments(docs, { batchBytes }), InvalidArgumentError);
  }
  await assert.rejects(items.importDocuments(docs, { target: 'append' as never }), InvalidArgumentError);
  await assert.rejects(items.importDocuments(42 as never), InvalidArgumentError);
  assert.equal(pulled, false);
});
