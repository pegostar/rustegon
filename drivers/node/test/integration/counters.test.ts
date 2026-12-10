// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { sharedServer, skipReason } from '../support/server.ts';
import { Filter, RustegonClientError, type RDocument } from '../../src/index.ts';

const server = await sharedServer();
after(async () => server?.stop());

void test('fr_cnt_001 TC-DRV-NODE-034 counters against rustegond: increment, get, delete, missing document', { skip: server === undefined ? skipReason() : false }, async () => {
  const s = server!;
  await using client = await s.admin();
  const dbName = `node_counters_${Date.now()}`;
  await client.createDatabase(dbName);
  try {
    const items = client.db(dbName).collection('items');
    await items.insertOne({ _id: 1n, k: 'a' });
    const c = items.counters(1n);
    await c.increment('views', 5n);
    await c.increment('views', -2);
    await c.increment('likes');
    assert.deepEqual(await c.get(['views', 'nope']), [
      { name: 'views', value: 3n },
      { name: 'nope', value: null },
    ]);
    assert.deepEqual(await c.get(), [
      { name: 'likes', value: 1n },
      { name: 'views', value: 3n },
    ]);
    await c.delete('views');
    assert.deepEqual(await c.get(['views']), [{ name: 'views', value: null }]);
    // Counters are not fields of the document.
    assert.equal(Object.keys((await items.findById(1n)) ?? {}).includes('likes'), false);
    await assert.rejects(items.counters(9n).increment('views'), (e: unknown) => e instanceof RustegonClientError && e.code === 1030);
    await client.withTransaction(async (txn) => {
      const t = txn.db(dbName).collection('items').counters(1n);
      await t.increment('likes', 2n);
      await t.increment('likes', 3n);
      assert.deepEqual(await t.get(['likes']), [{ name: 'likes', value: 6n }]);
    });
    assert.deepEqual(await c.get(['likes']), [{ name: 'likes', value: 6n }]);
  } finally {
    await client.dropDatabase(dbName, { ifExists: true });
  }
});

void test('fr_rev_002 TC-DRV-NODE-035 revisions against rustegond: list, get by _rev, revert, deleted bin', { skip: server === undefined ? skipReason() : false }, async () => {
  const s = server!;
  await using client = await s.admin();
  const dbName = `node_revisions_${Date.now()}`;
  await client.createDatabase(dbName);
  try {
    const db = client.db(dbName);
    const items = db.collection('items');
    await items.insertOne({ _id: 1n, n: 0n });
    await db.query('ALTER COLLECTION items SET REVISIONS (ENABLED)').toArray();
    const v0 = (await items.findById(1n)) as RDocument;
    await items.replaceOne(Filter.id(1n), { n: 1n });
    await items.replaceOne(Filter.id(1n), { n: 2n });
    assert.deepEqual((await items.listRevisions(1n)).map((d) => d.n), [1n, 0n]);
    assert.deepEqual((await items.listRevisions(1n, { limit: 1 })).map((d) => d.n), [1n]);
    assert.equal((await items.getRevision(1n, v0._rev as string))?.n, 0n);
    const reverted = await items.revert(1n, v0._rev as string);
    assert.deepEqual([reverted.document.n, reverted.inserted], [0n, false]);
    assert.notEqual(reverted.document._rev, v0._rev);
    await items.deleteOne(Filter.id(1n));
    assert.deepEqual((await items.listDeletedRevisions()).map((d) => d._id), [1n]);
    const back = await items.revert(1n, v0._rev as string);
    assert.equal(back.inserted, true);
    assert.deepEqual(await items.listDeletedRevisions(), []);
    assert.equal((await items.findById(1n))?.n, 0n);
  } finally {
    await client.dropDatabase(dbName, { ifExists: true });
  }
});
