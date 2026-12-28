// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

// TC-CHAOS-020: transactions through faulty links, one line of outcome each. The contract is in
// scripts/chaos-drivers.sh; the harness that breaks the links and checks the outcomes is
// tc_chaos_020_* in bins/rustegond/tests/cluster.rs.

import { CommitOutcomeUnknownError, Filter, RustegonClient, Update } from '../src/index.ts';

const client = new RustegonClient(process.env['RUSTEGON_URI'] ?? '');
const base = BigInt(process.env['CHAOS_BASE'] ?? '');
const end = Date.now() + Number(process.env['CHAOS_SECS']) * 1000;

async function worker(w: bigint): Promise<void> {
  for (let id = base + 100n + w; Date.now() < end; id += 4n) {
    try {
      await client.withTransaction(async (txn) => {
        const items = txn.collection('items');
        await items.insertOne({ _id: id });
        await items.insertOne({ _id: id + 1_000_000_000n });
        await items.updateOne(Filter.id(base + w), Update.inc('n', 1n));
      });
      console.log(`committed ${id}`);
    } catch (e) {
      console.log(`${e instanceof CommitOutcomeUnknownError ? 'unknown' : 'failed'} ${id} ${String(e)}`);
    }
  }
}

await Promise.all([0n, 1n, 2n, 3n].map(worker));
await client.close();
