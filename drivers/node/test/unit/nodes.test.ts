// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

/**
 * Several nodes (retry.yaml R9, R10; DEC-066, DEC-067) beyond the shared scenarios: what a random
 * choice of node cannot show there, on the in-process fake server.
 */

import { mock, test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { create } from '@bufbuild/protobuf';
import { setTimeout as sleep } from 'node:timers/promises';
import { FakeServer, SCRAM_PASSWORD, SCRAM_USER } from '../support/fake-server.ts';
import { deadEndpoints } from '../support/conformance/checks.ts';
import { AuthenticationError, RustegonClient, UnavailableError, type ClientOptions } from '../../src/index.ts';
import { SessionService, PingRequestSchema } from '../../src/generated/rustegon/v1/session_pb.js';
import { PoolNode } from '../../src/transport/channel-pool.ts';
import type { YamlMap } from '../support/files.ts';

/** A client of a fake server of `nodes` nodes; `hosts` picks its endpoints (default all). */
async function withNodes(
  nodes: number,
  script: YamlMap,
  options: ClientOptions,
  body: (client: RustegonClient, fake: FakeServer, endpoints: string[]) => Promise<void>,
  hosts: (endpoints: string[]) => string[] | Promise<string[]> = (e) => e,
): Promise<void> {
  const fake = new FakeServer(script, nodes);
  const endpoints = await fake.startNodes();
  const credential: ClientOptions = options.user === undefined ? { apiKey: 'rgn_fake_key' } : {};
  const client = new RustegonClient({ hosts: await hosts(endpoints), tls: false, database: 'fake', connectionsPerEndpoint: 1, ...credential, ...options });
  try {
    await body(client, fake, endpoints);
  } finally {
    await client.close();
    await fake.stop();
  }
}

/**
 * A relay in front of a fake node that can crash as a process does: its connections drop, by FIN
 * or by RST, and new ones are refused. (A fake server that shuts down resets its streams instead.)
 */
class Relay {
  private readonly sockets = new Set<net.Socket>();
  private readonly server: net.Server;

  constructor(target: string) {
    this.server = net.createServer((near) => {
      const far = net.connect(Number(target.split(':')[1]), '127.0.0.1');
      for (const s of [near, far]) {
        this.sockets.add(s);
        s.on('error', () => undefined);
        s.on('close', () => this.crash([near, far]));
      }
      near.pipe(far).pipe(near);
    });
  }

  async start(): Promise<string> {
    await new Promise<void>((resolve) => this.server.listen(0, '127.0.0.1', resolve));
    return `127.0.0.1:${(this.server.address() as net.AddressInfo).port}`;
  }

  crash(sockets: Iterable<net.Socket> = this.sockets, reset = false): void {
    if (sockets === this.sockets) {
      this.server.close();
    }
    for (const s of sockets) {
      if (reset) {
        s.resetAndDestroy();
      } else {
        s.destroy();
      }
    }
  }
}

/** `withNodes` on three nodes behind relays: `crash(node)` takes one down. */
async function withRelays(script: YamlMap, reset: boolean, body: (client: RustegonClient, fake: FakeServer, crash: (node: number) => void) => Promise<void>): Promise<void> {
  let relays: Relay[] = [];
  try {
    await withNodes(
      3,
      script,
      { maxRetries: 3, discoverTopology: false },
      (client, fake) => body(client, fake, (node) => relays[node]!.crash(undefined, reset)),
      (endpoints) => {
        relays = endpoints.map((e) => new Relay(e));
        return Promise.all(relays.map((r) => r.start()));
      },
    );
  } finally {
    relays.forEach((r) => r.crash());
  }
}

/** The node of the first call of `rpc`, as soon as it arrives. */
async function nodeOf(fake: FakeServer, rpc: string): Promise<number> {
  for (;;) {
    const call = fake.callsOf(rpc)[0];
    if (call !== undefined) {
      return call.node;
    }
    await sleep(5);
  }
}

const addresses = (client: RustegonClient): string[] => client.executor.pool.nodes.map((n) => n.address);

void test('fr_drv_005 TC-DRV-NODE-037 a node is left aside for 5 s, doubled at each failure in a row up to 60 s', () => {
  mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  try {
    const node = new PoolNode('db1:7700', []);
    const leftAside = (): number => {
      node.eject();
      // The other calls in flight fail with it: still one failure.
      node.eject();
      let s = 0;
      for (; node.ejected; s++) {
        mock.timers.tick(1_000);
      }
      return s;
    };
    assert.deepEqual([1, 2, 3, 4, 5, 6].map(leftAside), [5, 10, 20, 40, 60, 60]);
    node.eject();
    node.reached();
    assert.equal(node.ejected, false);
    assert.equal(leftAside(), 5);
  } finally {
    mock.timers.reset();
  }
});

for (const reset of [false, true]) {
  const how = reset ? 'RST' : 'FIN';
  void test(`fr_drv_005 TC-DRV-NODE-038 a lost write whose node is gone surfaces the first error, with no call elsewhere (${how})`, async () => {
    const script: YamlMap = { 'DocumentService.Insert': [{ delayMs: 1_000n, ok: null }] };
    await withRelays(script, reset, async (client, fake, crash) => {
      const failed = assert.rejects(client.db().collection('c').insertOne({ _id: 7n }), (e: unknown) => {
        assert.ok(e instanceof UnavailableError, String(e));
        assert.equal(e.code, 3002);
        // The lost connection, not the refused one of the retry.
        assert.doesNotMatch(e.message, /No connection established|could not connect/);
        return true;
      });
      const node = await nodeOf(fake, 'DocumentService.Insert');
      crash(node);
      await failed;
      assert.equal(fake.callsOf('DocumentService.Insert').length, 1);
      assert.equal(client.executor.pool.nodes[node]!.ejected, true, 'the retry found the node gone');
    });
  });

  void test(`fr_drv_005 TC-DRV-NODE-038 a commit whose node is gone is resolved by another node (${how})`, async () => {
    const script: YamlMap = { 'TransactionService.Commit': [{ delayMs: 1_000n, ok: null }] };
    await withRelays(script, reset, async (client, fake, crash) => {
      let runs = 0;
      const done = client.withTransaction(async (txn) => {
        runs++;
        await txn.collection('c').insertOne({ _id: 1n });
      });
      const node = await nodeOf(fake, 'TransactionService.Commit');
      crash(node);
      await done;
      assert.equal(runs, 1);
      const [status, ...more] = fake.callsOf('TransactionService.Status');
      assert.notEqual(status!.node, node);
      assert.equal(more.length, 0);
    });
  });
}

void test('fr_drv_005 TC-DRV-NODE-039 announced nodes come and go, the endpoints of the settings stay', async () => {
  mock.timers.enable({ apis: ['Date'], now: Date.now() });
  try {
    await withNodes(
      3,
      {},
      {},
      async (client, fake, [a, b, c]) => {
        const after = async (ms: number, announced: string[]): Promise<string[]> => {
          mock.timers.tick(ms);
          fake.nodeAddresses = announced;
          await client.ping();
          return addresses(client);
        };
        assert.deepEqual(await after(0, [a!, b!]), [a, b]);
        const gone = client.executor.pool.nodes[1]!;
        assert.deepEqual(await after(59_000, [a!, c!]), [a, b], 'not before 60 s');
        assert.deepEqual(await after(2_000, [a!, 'no address!', c!, c!]), [a, c]);
        // What it holds is still served by the node that left.
        assert.equal(client.executor.pool.acquire({ only: gone }).node, gone);
        await client.executor.unary(SessionService.method.ping, create(PingRequestSchema), { kind: 'none', only: gone });
        assert.equal(fake.callsOf('SessionService.Ping').at(-1)!.node, 1);
        assert.deepEqual(await after(61_000, []), [a, c], 'an empty answer changes nothing');
        assert.deepEqual(await after(61_000, [b!]), [a, b], 'the endpoint of the settings stays');
        assert.equal(fake.callsOf('SessionService.GetServerInfo').length, 4);
      },
      ([a]) => [a!],
    );
  } finally {
    mock.timers.reset();
  }
});

void test('fr_drv_005 TC-DRV-NODE-040 discovery neither fails nor holds the call, and does not follow a failed login', async () => {
  const failing: YamlMap = { 'SessionService.GetServerInfo': [{ error: { code: 4002n, retryable: false } }] };
  await withNodes(1, failing, {}, async (client, fake) => {
    await client.ping();
    await client.ping();
    assert.equal(fake.callsOf('SessionService.GetServerInfo').length, 1);
  });
  const hanging: YamlMap = { 'SessionService.GetServerInfo': [{ delayMs: 7_000n, ok: null }] };
  await withNodes(1, hanging, {}, async (client) => {
    const start = performance.now();
    await client.ping();
    const waited = performance.now() - start;
    assert.ok(waited > 4_000 && waited < 6_500, `waited ${waited} ms`);
  });
  await withNodes(1, {}, { user: SCRAM_USER, password: 'wrong-password' }, async (client, fake) => {
    await assert.rejects(client.connect(), AuthenticationError);
    assert.deepEqual(fake.calls.map((c) => c.rpc), ['AuthService.Authenticate']);
  });
});

void test('fr_drv_005 TC-DRV-NODE-041 connect() and concurrent first calls get past unreachable nodes', async () => {
  const options: ClientOptions = { user: SCRAM_USER, password: SCRAM_PASSWORD, maxRetries: 0, discoverTopology: false };
  const oneUp = async (e: string[]): Promise<string[]> => [...(await deadEndpoints(2)), ...e];
  for (let round = 0; round < 3; round++) {
    await withNodes(1, {}, options, (client) => client.connect(), oneUp);
    // The calls share one login, which may start on a node that is down.
    await withNodes(
      1,
      {},
      options,
      async (client, _, [up]) => {
        await Promise.all(Array.from({ length: 20 }, () => client.ping()));
        assert.equal(client.executor.pool.nodes.find((n) => n.address === up)!.ejected, false);
      },
      oneUp,
    );
  }
});
