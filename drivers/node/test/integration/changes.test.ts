// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

// Change streams and data subscriptions (FR-CDC-001, FR-CDC-005, PD-356) against a real `rustegond`.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { sharedServer, skipReason } from '../support/server.ts';
import { InvalidArgumentError, InvalidStateError } from '../../src/index.ts';

const server = await sharedServer();
after(async () => server?.stop());
const skip = server === undefined ? skipReason() : false;

// What the shared conformance cases (TC-DRV-CONF-CHANGES-001…007) do not show.
void test(
  'TC-DRV-NODE-036 change stream and subscription details: event database, timestamp and token, watch refused in a transaction, stored definition, redelivery keeps the batch id',
  { skip, timeout: 60_000 },
  async () => {
    await using client = await server!.admin();
    const dbName = `node_cdc036_${Date.now()}`;
    const subscription = `${dbName}_s`;
    await client.createDatabase(dbName);
    try {
      const db = client.db(dbName);
      await db.createCollection('c');
      const coll = db.collection('c');

      const stream = await coll.watch({ resolvedIntervalMs: 100 });
      assert.equal(stream.resumeToken.length, 0, 'opened from now');
      await coll.insertOne({ _id: 1n });
      const e = await stream.next();
      assert.ok(e !== null);
      assert.deepEqual([e.operation, e.database, e.id], ['insert', dbName, 1n]);
      assert.ok(e.commitTimestamp.wallNanos > 0n);
      assert.ok(e.resumeToken.length > 0);
      assert.deepEqual(stream.resumeToken, e.resumeToken);
      // close() ends a waiting next() too.
      const waiting = stream.next();
      await stream.close();
      await assert.rejects(waiting, InvalidStateError);
      await assert.rejects(stream.next(), InvalidStateError);

      const txn = await client.beginTransaction();
      await assert.rejects(txn.db(dbName).collection('c').watch(), InvalidArgumentError);
      await assert.rejects(txn.db(dbName).watch(), InvalidArgumentError);
      await txn.close();

      const info = await client.createSubscription(subscription, {
        database: dbName,
        collection: 'c',
        filter: "op = 'insert'",
        fullDocument: true,
        ackTimeoutMs: 7_000,
        batchMax: 10,
        startAfter: e.resumeToken,
      });
      assert.deepEqual(
        { ...info, frontiers: info.frontiers.length, createdAtMs: info.createdAtMs > 0 },
        {
          name: subscription,
          database: dbName,
          collection: 'c',
          filter: "op = 'insert'",
          fullDocument: true,
          fullDocumentBeforeChange: false,
          concurrent: false,
          partitions: 1,
          ackTimeoutMs: 7_000,
          batchMax: 10,
          frontiers: 1,
          createdAtMs: true,
        },
      );
      assert.ok((await client.listSubscriptions()).some((i) => i.name === subscription));

      await coll.insertOne({ _id: 2n });
      let w = await client.consume(subscription);
      const first = await w.next();
      assert.ok(first !== null);
      assert.equal(first.events.length, 1, 'started after the first insert');
      assert.equal(first.events[0]!.id, 2n);
      assert.ok(first.events[0]!.fullDocument !== undefined);
      await w.close();
      w = await client.consume(subscription);
      const again = await w.next();
      assert.equal(again?.id, first.id, 'a redelivery keeps the batch id');
      await w.ack(again!);
      await w.close();
      await w.close();
      await assert.rejects(w.next(), InvalidStateError);
      await assert.rejects(w.ack(again!), InvalidStateError);

      assert.equal(await client.deleteSubscription(subscription), true);
    } finally {
      await client.deleteSubscription(subscription).catch(() => undefined);
      await client.dropDatabase(dbName, { ifExists: true });
    }
  },
);
