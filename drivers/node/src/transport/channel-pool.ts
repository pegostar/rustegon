// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

import { readFileSync } from 'node:fs';
import * as grpc from '@grpc/grpc-js';
import { authorityOf, parseHost, type ResolvedSettings } from '../settings.ts';
import { InvalidArgumentError, RustegonTimeoutError, UnavailableError, clientInfo } from '../errors/errors.ts';

/** How long a node that cannot be reached is left aside: doubled at each failure in a row (R9). */
const EJECT_BASE_MS = 5_000;
const EJECT_CAP_MS = 60_000;

/** One gRPC channel (HTTP/2 connection) and the calls in flight on it. */
export interface Slot {
  readonly client: grpc.Client;
  readonly node: PoolNode;
  inFlight: number;
}

/** One node of the cluster: its channels and whether it can be reached (retry.yaml R9). */
export class PoolNode {
  /** `host:port`, normalized. */
  readonly address: string;
  readonly slots: Slot[];
  /** Connection failures in a row. */
  private failures = 0;
  private ejectedUntil = 0;

  constructor(address: string, clients: readonly grpc.Client[]) {
    this.address = address;
    this.slots = clients.map((client) => ({ client, node: this, inFlight: 0 }));
  }

  get ejected(): boolean {
    return Date.now() < this.ejectedUntil;
  }

  /** Leaves the node aside for 5 s, doubled at each failure in a row up to 60 s. */
  eject(): void {
    // The calls in flight when a node dies fail together: they count as one failure.
    if (this.ejected) {
      return;
    }
    this.ejectedUntil = Date.now() + Math.min(EJECT_CAP_MS, EJECT_BASE_MS * 2 ** this.failures);
    this.failures++;
  }

  reached(): void {
    this.failures = 0;
    this.ejectedUntil = 0;
  }
}

/** What limits the choice of a channel (retry.yaml R9). */
export interface Choice {
  /** The only node that will do. */
  readonly only?: PoolNode | undefined;
  /** Nodes this operation could not reach. */
  readonly unreached?: ReadonlySet<PoolNode>;
  /** The channel whose call just failed: taken again only when there is no other. */
  readonly avoid?: Slot | undefined;
  /** Prefer a node other than that of `avoid`, not only another channel. */
  readonly otherNode?: boolean;
}

/** The items that satisfy `keep`, or all of them when none does. */
function preferred<T>(items: readonly T[], keep: (item: T) => boolean): readonly T[] {
  const kept = items.filter(keep);
  return kept.length > 0 ? kept : items;
}

/**
 * The nodes the client knows, `connectionsPerEndpoint` channels each (node-driver.md §3): the
 * endpoints of the settings and the nodes the cluster announced (R10). Every channel uses its own
 * subchannel pool: grpc-js shares one connection between clients with the same target and
 * options otherwise, which would turn the configured channels into one connection.
 */
export class ChannelPool {
  private readonly settings: ResolvedSettings;
  private readonly credentials: grpc.ChannelCredentials;
  /** The endpoints of the settings: always candidates. */
  private readonly seeds: readonly PoolNode[];
  /** The announced nodes that are no seeds. */
  private discovered: readonly PoolNode[] = [];
  /**
   * Every node ever announced. One that left keeps its channels, because the transactions and
   * cursors it holds still need them; without calls grpc-js closes the connection by itself
   * (channel idle timeout, 30 min), and `close()` closes them all.
   */
  private readonly announcedEver = new Map<string, PoolNode>();
  private closed = false;

  constructor(settings: ResolvedSettings) {
    this.settings = settings;
    this.credentials = channelCredentials(settings);
    this.seeds = settings.hosts.map((host) => this.node(authorityOf(host)));
  }

  private node(address: string): PoolNode {
    const options: grpc.ChannelOptions = {
      'grpc.use_local_subchannel_pool': 1,
      'grpc.keepalive_time_ms': 30_000,
      'grpc.keepalive_timeout_ms': 10_000,
      'grpc.keepalive_permit_without_calls': 1,
      // PD-119 (as .NET and Java): a failed channel reconnects with backoff capped at 5 s.
      'grpc.initial_reconnect_backoff_ms': 100,
      'grpc.max_reconnect_backoff_ms': 5_000,
      'grpc.max_receive_message_length': 64 * 1024 * 1024,
      'grpc.max_send_message_length': 64 * 1024 * 1024,
      'grpc.primary_user_agent': 'rustegon-node',
    };
    if (this.settings.tlsServerName !== null) {
      options['grpc.ssl_target_name_override'] = this.settings.tlsServerName;
      options['grpc.default_authority'] = this.settings.tlsServerName;
    }
    return new PoolNode(
      address,
      Array.from({ length: this.settings.connectionsPerEndpoint }, () => new grpc.Client(address, this.credentials, options)),
    );
  }

  /** The nodes new calls may go to. */
  get nodes(): readonly PoolNode[] {
    return [...this.seeds, ...this.discovered];
  }

  /** Makes the announced nodes that are no seeds the discovered ones (R10); skips what is no address. */
  announce(addresses: readonly string[]): void {
    if (this.closed) {
      return;
    }
    const discovered = new Set<PoolNode>();
    for (const text of addresses) {
      let address: string;
      try {
        address = authorityOf(parseHost(text));
      } catch {
        continue;
      }
      if (this.seeds.some((n) => n.address === address)) {
        continue;
      }
      let node = this.announcedEver.get(address);
      if (node === undefined) {
        node = this.node(address);
        this.announcedEver.set(address, node);
      }
      discovered.add(node);
    }
    this.discovered = [...discovered];
  }

  /**
   * Picks a channel: power of two choices on calls in flight (dotnet-driver.md §3), among the
   * nodes that can be reached as far as the client knows and `choice` allows. Every limit but
   * `only` gives way when nothing would be left: a node left aside may be back.
   */
  acquire(choice: Choice = {}): Slot {
    const { only, unreached, avoid, otherNode } = choice;
    let nodes = only === undefined ? preferred(this.nodes, (n) => unreached?.has(n) !== true) : [only];
    nodes = preferred(nodes, (n) => !n.ejected);
    if (avoid !== undefined && otherNode === true) {
      nodes = preferred(nodes, (n) => n !== avoid.node);
    }
    const candidates = preferred(nodes.flatMap((n) => n.slots), (s) => s !== avoid);
    const a = candidates[Math.floor(Math.random() * candidates.length)];
    const b = candidates[Math.floor(Math.random() * candidates.length)];
    if (a === undefined || b === undefined) {
      throw new Error('channel pool is empty (driver bug)');
    }
    return a.inFlight <= b.inFlight ? a : b;
  }

  /**
   * Waits until the slot's channel is connected, at most `connectTimeoutMs` (PD-081, as Java: the
   * TLS handshake is included) and not past `until`. A channel in TRANSIENT_FAILURE returns false at
   * once so that the call fails fast with UNAVAILABLE instead of waiting for the next reconnect.
   */
  async ensureConnected(slot: Slot, until: number, signal?: AbortSignal): Promise<boolean> {
    const channel = slot.client.getChannel();
    const connectTimeoutMs = this.settings.connectTimeoutMs;
    const deadline = Math.min(until, Date.now() + connectTimeoutMs);
    for (;;) {
      const state = channel.getConnectivityState(true);
      if (state === grpc.connectivityState.READY || state === grpc.connectivityState.TRANSIENT_FAILURE) {
        return state === grpc.connectivityState.READY;
      }
      if (state === grpc.connectivityState.SHUTDOWN) {
        throw new UnavailableError({ ...clientInfo(3002), retryable: true }, 'the channel is shut down');
      }
      signal?.throwIfAborted();
      const changed = await new Promise<boolean>((resolve) => {
        channel.watchConnectivityState(state, deadline, (err?: Error) => resolve(err === undefined));
      });
      if (!changed) {
        if (deadline === until) {
          throw new RustegonTimeoutError(clientInfo(5006), `the operation timeout expired while connecting to ${slot.node.address}`);
        }
        throw new UnavailableError(
          { ...clientInfo(3002), retryable: true },
          `could not connect to ${slot.node.address} within ${connectTimeoutMs} ms`,
        );
      }
    }
  }

  close(): void {
    this.closed = true;
    for (const n of [...this.seeds, ...this.announcedEver.values()]) {
      for (const s of n.slots) {
        s.client.close();
      }
    }
  }
}

function channelCredentials(settings: ResolvedSettings): grpc.ChannelCredentials {
  if (!settings.tls) {
    return grpc.credentials.createInsecure();
  }
  const read = (path: string | null, what: string): Buffer | null => {
    if (path === null) {
      return null;
    }
    try {
      return readFileSync(path);
    } catch (e) {
      throw new InvalidArgumentError(`cannot read the ${what} (${(e as NodeJS.ErrnoException).code ?? 'error'})`);
    }
  };
  // Without tlsCaFile the system roots verify the server (Node's default CA store).
  return grpc.credentials.createSsl(
    read(settings.tlsCaFile, 'tlsCaFile'),
    read(settings.tlsKeyFile, 'tlsKeyFile'),
    read(settings.tlsCertificateFile, 'tlsCertificateFile'),
  );
}
