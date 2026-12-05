// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

// Bulk import fast path (FR-BLK-002, PD-328) against a real `rustegond`.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { sharedServer, skipReason } from '../support/server.ts';
import { DuplicateKeyError, Filter, IndexKeys, ObjectId, RustegonError, type RDocument } from '../../src/index.ts';

const server = await sharedServer();
after(async () => server?.stop());
const skip = server === undefined ? skipReason() : false;

void test('TC-DRV-NODE-013 importDocuments CREATE: 250 documents in several batches, server-generated ids (FR-BLK-002)', { skip }, async () => {
  await using client = await server!.admin();
  const dbName = `node_import_create_${Date.now()}`;
  await client.createDatabase(dbName);
  try {
    const items = client.db(dbName).collection('items');
    // An AsyncIterable input; every fifth document has no _id. The padding makes a 2048-byte
    // batch hold a few documents only, so the stream carries many batches.
    async function* docs(): AsyncGenerator<RDocument> {
      for (let i = 0; i < 250; i++) {
        const d: RDocument = { n: BigInt(i), pad: 'x'.repeat(200) };
        yield i % 5 === 0 ? d : { _id: BigInt(i), ...d };
      }
    }
    const r = await items.importDocuments(docs(), { batchBytes: 2048 });
    assert.equal(r.documents, 250);
    assert.ok(r.bytes > 0);
    assert.ok(r.visibleAt.wallNanos > 0n);
    const all = await items.find().toArray();
    assert.equal(all.length, 250);
    const generated = all.filter((d) => (d.n as bigint) % 5n === 0n);
    assert.equal(generated.length, 50);
    assert.ok(generated.every((d) => d._id instanceof ObjectId));
    assert.deepEqual((await items.findById(7n))?.n, 7n);
  } finally {
    await client.dropDatabase(dbName, { ifExists: true });
  }
});

void test('TC-DRV-NODE-014 importDocuments REPLACE_EMPTY keeps the unique index; a non-empty target is refused with RGN-1031 not_empty (FR-BLK-002)', { skip }, async () => {
  await using client = await server!.admin();
  const dbName = `node_import_replace_${Date.now()}`;
  await client.createDatabase(dbName);
  try {
    const db = client.db(dbName);
    await db.createCollection('users');
    const users = db.collection('users');
    await users.createIndex('by_email', IndexKeys.ascending('email'), { unique: true });
    const input = Array.from({ length: 20 }, (_, i) => ({ _id: BigInt(i), email: `u${String(i)}@example.com` }));
    const r = await users.importDocuments(input, { target: 'replace_empty' });
    assert.equal(r.documents, 20);
    assert.equal((await users.find().toArray()).length, 20);
    assert.equal((await users.find(Filter.eq('email', 'u3@example.com')).toArray()).length, 1);
    await assert.rejects(users.insertOne({ _id: 100n, email: 'u3@example.com' }), DuplicateKeyError);

    await assert.rejects(
      users.importDocuments([{ _id: 200n, email: 'new@example.com' }], { target: 'replace_empty' }),
      (e: unknown) => e instanceof RustegonError && e.code === 1031 && e.details.reason === 'not_empty',
    );
    assert.equal((await users.find().toArray()).length, 20);
    assert.equal(await users.findById(200n), null);
  } finally {
    await client.dropDatabase(dbName, { ifExists: true });
  }
});

void test('TC-DRV-NODE-015 importDocuments with a duplicate _id fails with RGN-1005 and leaves no collection (FR-BLK-002)', { skip }, async () => {
  await using client = await server!.admin();
  const dbName = `node_import_dup_${Date.now()}`;
  await client.createDatabase(dbName);
  try {
    const db = client.db(dbName);
    await assert.rejects(
      db.collection('items').importDocuments([{ _id: 1n }, { _id: 2n }, { _id: 1n }]),
      (e: unknown) => e instanceof DuplicateKeyError && e.code === 1005,
    );
    assert.ok(!(await db.listCollectionNames()).includes('items'));
  } finally {
    await client.dropDatabase(dbName, { ifExists: true });
  }
});
