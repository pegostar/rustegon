// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FakeServer, FAKE_TXN_ID } from '../support/fake-server.ts';
import { RustegonClient, InvalidArgumentError, decodeValue } from '../../src/index.ts';
import type { YamlMap } from '../support/files.ts';

/** A client of a scripted fake server (no SCRAM: an API key needs no login exchange). */
async function withFake(script: YamlMap, retryWrites: boolean, body: (client: RustegonClient, fake: FakeServer) => Promise<void>): Promise<void> {
  const fake = new FakeServer(script);
  const endpoint = await fake.start();
  const client = new RustegonClient({ hosts: [endpoint], tls: false, apiKey: 'rgn_fake_key', database: 'fake', retryWrites, maxRetries: 1, connectionsPerEndpoint: 1 });
  try {
    await body(client, fake);
  } finally {
    await client.close();
    await fake.stop();
  }
}

interface CountersCall {
  id?: { rdocValue: Uint8Array };
  increments: { name: string; delta: bigint }[];
  names: string[];
  deletes: string[];
}

const UNAVAILABLE = { error: { code: 3002n, retryable: true } };

void test('fr_cnt_001 TC-DRV-NODE-031 counters handle: request shapes, null values, argument checks', async () => {
  const script: YamlMap = { 'DocumentService.Counters': [{ ok: { counters: [{ name: 'views', value: 3n }, { name: 'nope' }] } }] };
  await withFake(script, true, async (client, fake) => {
    const c = client.db('fake').collection('c').counters(7n);
    assert.deepEqual(await c.get(['views', 'nope']), [
      { name: 'views', value: 3n },
      { name: 'nope', value: null },
    ]);
    await c.increment('views');
    await c.increment('views', -2);
    await c.delete('views');
    const calls = fake.callsOf('DocumentService.Counters').map((x) => x.request as unknown as CountersCall);
    assert.equal(calls.length, 4);
    assert.equal(decodeValue(calls[0]!.id!.rdocValue), 7n);
    assert.deepEqual([calls[0]!.names, calls[0]!.increments, calls[0]!.deletes], [['views', 'nope'], [], []]);
    assert.deepEqual(calls[1]!.increments.map((i) => [i.name, i.delta]), [['views', 1n]]);
    assert.deepEqual(calls[2]!.increments.map((i) => [i.name, i.delta]), [['views', -2n]]);
    assert.deepEqual([calls[3]!.deletes, calls[3]!.increments, calls[3]!.names], [['views'], [], []]);
    // Argument misuse fails before any I/O.
    await assert.rejects(c.increment('', 1n), InvalidArgumentError);
    await assert.rejects(c.increment('x', 1.5), InvalidArgumentError);
    await assert.rejects(c.increment('x', 2n ** 63n), InvalidArgumentError);
    assert.throws(() => client.db('fake').collection('c').counters(null), InvalidArgumentError);
    assert.equal(fake.callsOf('DocumentService.Counters').length, 4);
  });
});

void test('fr_cnt_001 TC-DRV-NODE-032 counters retry classes: get is a read, increment a write with one request id (retry.yaml R7)', async () => {
  const script: YamlMap = { 'DocumentService.Counters': [UNAVAILABLE, {}, UNAVAILABLE, {}, UNAVAILABLE] };
  await withFake(script, true, async (client, fake) => {
    const c = client.db('fake').collection('c').counters(1n);
    await c.get();
    await c.increment('n', 1n);
    const calls = fake.callsOf('DocumentService.Counters');
    assert.equal(calls.length, 4);
    assert.equal(calls[2]!.requestId, calls[3]!.requestId);
  });
  await withFake({ 'DocumentService.Counters': [UNAVAILABLE, {}] }, false, async (client, fake) => {
    await assert.rejects(client.db('fake').collection('c').counters(1n).increment('n'), (e: unknown) => (e as { code?: number }).code === 3002);
    assert.equal(fake.callsOf('DocumentService.Counters').length, 1);
  });
});

void test('fr_rev_002 TC-DRV-NODE-033 revisions: requests, decoding, absent revision, transaction id', async () => {
  const script: YamlMap = {
    'DocumentService.ListRevisions': [{ ok: { revisions: [{ _id: 1n, n: 1n }, { _id: 1n, n: 0n }] } }],
    'DocumentService.GetRevision': [{ ok: {} }],
    'DocumentService.Revert': [{ ok: { document: { _id: 1n, n: 0n }, inserted: true } }],
    'DocumentService.ListDeletedRevisions': [{ ok: { documents: [{ _id: 2n }] } }],
  };
  await withFake(script, true, async (client, fake) => {
    const items = client.db('fake').collection('items');
    assert.deepEqual(await items.listRevisions(1n, { limit: 2 }), [
      { _id: 1n, n: 1n },
      { _id: 1n, n: 0n },
    ]);
    assert.equal(await items.getRevision(1n, 'r1'), null);
    assert.deepEqual(await items.revert(1n, 'r0'), { document: { _id: 1n, n: 0n }, inserted: true });
    assert.deepEqual(await items.listDeletedRevisions(), [{ _id: 2n }]);
    assert.equal((fake.callsOf('DocumentService.ListRevisions')[0]!.request as unknown as { limit?: number }).limit, 2);
    assert.equal((fake.callsOf('DocumentService.Revert')[0]!.request as unknown as { rev: string }).rev, 'r0');
    await assert.rejects(items.getRevision(1n, ''), InvalidArgumentError);
    await assert.rejects(items.listRevisions(1n, { limit: -1 }), InvalidArgumentError);
    // A transaction-bound collection sends its txn_id with every new operation.
    await client.withTransaction(async (txn) => {
      const t = txn.collection('items');
      await t.counters(1n).increment('n');
      await t.listRevisions(1n);
      await t.revert(1n, 'r0');
    });
    for (const rpc of ['DocumentService.Counters', 'DocumentService.ListRevisions', 'DocumentService.Revert']) {
      assert.equal(fake.callsOf(rpc).at(-1)!.txnId, FAKE_TXN_ID, rpc);
    }
  });
});
