// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

import * as grpc from '@grpc/grpc-js';
import { setTimeout as sleep } from 'node:timers/promises';
import { randomInt } from 'node:crypto';
import { create, type DescMessage, type DescMethod, type MessageShape } from '@bufbuild/protobuf';
import { GetServerInfoRequestSchema, SessionService } from '../generated/rustegon/v1/session_pb.js';
import { ChannelPool, type PoolNode, type Slot } from './channel-pool.ts';
import {
  CAUSALITY_TOKEN_HEADER,
  REQUEST_ID_HEADER,
  clientStreamCall,
  errorFromServiceError,
  hasErrorDetail,
  isServiceError,
  neverConnected,
  newRequestId,
  serverStreamCall,
  unaryCall,
} from './calls.ts';
import { SessionAuthenticator, raceAbort } from '../auth/session.ts';
import { InvalidStateError, RateLimitedError, RustegonError, UnavailableError, clientInfo } from '../errors/errors.ts';
import type { ResolvedSettings } from '../settings.ts';
import type { ClientSession } from '../session.ts';

/** Retry class of an operation (retry.yaml R7). */
export type OperationKind = 'read' | 'write' | 'none';

export interface CallSpec {
  readonly kind: OperationKind;
  /** Operation timeout (one deadline for every attempt, R8); default `operationTimeoutMs`. */
  readonly timeoutMs?: number | undefined;
  readonly session?: ClientSession | undefined;
  readonly signal?: AbortSignal | undefined;
  /** The node that holds the operation's transaction or cursor: no other can serve it (R9). */
  readonly only?: PoolNode | undefined;
  /** The node that knows most about it: any other when that one cannot be reached (R9). */
  readonly first?: PoolNode | undefined;
}

/** A result and the node it came from: what the call opened (transaction, cursor) lives there. */
export interface Located<T> {
  readonly value: T;
  readonly node: PoolNode;
}

/** One attempt, as its body sees it. */
interface Attempt {
  /** Set by the body when the attempt cannot be repeated. */
  noRetry: boolean;
}

type Body<T> = (slot: Slot, md: grpc.Metadata, options: grpc.CallOptions, attempt: Attempt) => Promise<T>;

/** Topology discovery (R10): how often, and how long a call may wait for it. */
const DISCOVERY_PERIOD_MS = 60_000;
const DISCOVERY_TIMEOUT_MS = 5_000;

/** retry.yaml backoff: full jitter, base 10 ms, factor 2, cap 1 s. */
export const BACKOFF_BASE_MS = 10;
export const BACKOFF_CAP_MS = 1_000;

/** The backoff before retry number `attempt` (1-based): uniform in [0, min(cap, base·2^(n−1))]. */
export function backoffMs(attempt: number): number {
  const ceiling = Math.min(BACKOFF_CAP_MS, BACKOFF_BASE_MS * 2 ** Math.max(0, attempt - 1));
  return randomInt(Math.floor(ceiling) + 1);
}

/** RGN-3004: the node is shutting down. */
const NODE_DRAINING = 3004;

/**
 * Whether a write that was sent and failed with `e` may still have been applied (R9): the answer
 * was lost, or the server itself does not know (RGN-3002, RGN-2006). Not
 * RGN-3002 with the reason `not_run`: the server says it surely did not run (DEC-076).
 */
function mayHaveBeenApplied(e: RustegonError): boolean {
  return !hasErrorDetail(e) || (e.code === 3002 && e.details.reason !== 'not_run') || e.code === 2006;
}

/** Sleeps at least `ms` (timers may fire a little early on some platforms). */
export async function delayAtLeast(ms: number, signal?: AbortSignal): Promise<void> {
  const start = performance.now();
  let left = ms;
  while (left > 0) {
    await sleep(Math.ceil(left), undefined, { signal });
    left = ms - (performance.now() - start);
  }
}

/**
 * Runs gRPC calls with the driver's policy: authentication, request id, deadline, causality
 * token, error mapping and the rules R1–R10 of retry.yaml.
 */
export class OperationExecutor {
  readonly pool: ChannelPool;
  readonly auth: SessionAuthenticator;
  readonly settings: ResolvedSettings;
  private closed = false;
  /** When the next topology discovery is due (R10). */
  private discoveryDue = 0;

  constructor(settings: ResolvedSettings) {
    this.settings = settings;
    this.auth = new SessionAuthenticator(settings);
    this.pool = new ChannelPool(settings);
  }

  get isClosed(): boolean {
    return this.closed;
  }

  throwIfClosed(): void {
    if (this.closed) {
      throw new InvalidStateError('The client is closed.');
    }
  }

  async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    await this.auth.logout(this.pool.acquire().client);
    this.pool.close();
  }

  /** Logs in now (Client.Create: credentials are checked when the client connects). */
  async connect(signal?: AbortSignal): Promise<void> {
    await this.run({ kind: 'none', signal }, (slot) => this.auth.authorization(slot, signal));
  }

  async unary<I extends DescMessage, O extends DescMessage>(
    method: DescMethod & { input: I; output: O; methodKind: 'unary' },
    request: MessageShape<I>,
    call: CallSpec,
  ): Promise<MessageShape<O>> {
    return (await this.unaryLocated(method, request, call)).value;
  }

  /** `unary`, also returning the node that answered. */
  async unaryLocated<I extends DescMessage, O extends DescMessage>(
    method: DescMethod & { input: I; output: O; methodKind: 'unary' },
    request: MessageShape<I>,
    call: CallSpec,
  ): Promise<Located<MessageShape<O>>> {
    return this.run(call, async (slot, md, options) => {
      const r = await unaryCall(slot.client, method, request, md, options, call.signal);
      call.session?.observe(r.trailers);
      return r.value;
    });
  }

  /**
   * A client stream (bulk import, FR-BLK-002); never retried: the first attempt consumes the
   * input, which cannot be replayed.
   */
  async clientStream<I extends DescMessage, O extends DescMessage>(
    method: DescMethod & { input: I; output: O; methodKind: 'client_streaming' },
    requests: AsyncIterable<MessageShape<I>>,
    call: CallSpec,
  ): Promise<MessageShape<O>> {
    const { value } = await this.run(call, async (slot, md, options, attempt) => {
      attempt.noRetry = true;
      const r = await clientStreamCall(slot.client, method, requests, md, options, call.signal);
      call.session?.observe(r.trailers);
      return r.value;
    });
    return value;
  }

  /** A server stream read to the end, and its node; never retried once a message arrived (R3). */
  async serverStream<I extends DescMessage, O extends DescMessage>(
    method: DescMethod & { input: I; output: O; methodKind: 'server_streaming' },
    request: MessageShape<I>,
    call: CallSpec,
  ): Promise<Located<MessageShape<O>[]>> {
    return this.run(call, async (slot, md, options, attempt) => {
      const received: MessageShape<O>[] = [];
      try {
        const trailers = await serverStreamCall(slot.client, method, request, md, options, received, call.signal);
        call.session?.observe(trailers);
        return received;
      } catch (e) {
        if (received.length > 0) {
          attempt.noRetry = true;
        }
        throw e;
      }
    });
  }

  /**
   * Opens a long-lived stream (change streams, subscription consumers) under the same policy:
   * `open` gets the attempt's channel and headers, starts the call without a deadline and
   * resolves once the server accepted it. `call.timeoutMs` bounds the retries only.
   */
  async openStream<T>(call: CallSpec, open: (client: grpc.Client, md: grpc.Metadata) => Promise<T>): Promise<T> {
    return (await this.run(call, (slot, md) => open(slot.client, md))).value;
  }

  private async run<T>(call: CallSpec, body: Body<T>): Promise<Located<T>> {
    const r = await this.runRetrying(call, body);
    if (this.settings.discoverTopology && Date.now() >= this.discoveryDue) {
      this.discoveryDue = Date.now() + DISCOVERY_PERIOD_MS;
      await this.discover(call.signal);
    }
    return r;
  }

  /**
   * Asks a node for the addresses the cluster announces (R10); never rejects. Done by a call and
   * not by a timer: the client would need a background task for one short call a minute.
   */
  private async discover(signal: AbortSignal | undefined): Promise<void> {
    const ignore = (): void => undefined;
    const method = SessionService.method.getServerInfo;
    const work = this.runRetrying({ kind: 'none', timeoutMs: DISCOVERY_TIMEOUT_MS }, (slot, md, options) =>
      unaryCall(slot.client, method, create(GetServerInfoRequestSchema), md, options),
    ).then(({ value }) => {
      // A single node, or an older server, announces nothing.
      if (value.value.nodeAddresses.length > 0) {
        this.pool.announce(value.value.nodeAddresses);
      }
    }, ignore);
    // The wait is bounded apart from the call, which may join a login with a longer timeout. A
    // caller that cancels stops waiting too: its operation has already succeeded.
    const bounded = raceAbort(work, AbortSignal.timeout(DISCOVERY_TIMEOUT_MS)).catch(ignore);
    await raceAbort(bounded, signal).catch(ignore);
  }

  private async runRetrying<T>(call: CallSpec, body: Body<T>): Promise<Located<T>> {
    this.throwIfClosed();
    call.signal?.throwIfAborted();
    // One id for every attempt: a resent write after a lost reply is deduplicated by the server
    // (protocol.md §5.1) instead of executing twice.
    const requestId = newRequestId();
    const deadline = Date.now() + (call.timeoutMs ?? this.settings.operationTimeoutMs);
    let retries = 0;
    let reauthenticated = false;
    let failed: Slot | undefined;
    let otherNode = false;
    let only = call.only ?? call.first;
    // Nodes this operation could not reach.
    const unreached = new Set<PoolNode>();
    // The failure of a write that may have been applied: only its node can tell (R9).
    let unknown: RustegonError | undefined;
    /** Whether the operation may go on to a node it has not tried when `node` cannot be reached. */
    const canMove = (node: PoolNode): boolean =>
      call.only === undefined && unknown === undefined && Date.now() < deadline && this.pool.nodes.some((n) => n !== node && !unreached.has(n));
    for (;;) {
      const slot = this.pool.acquire({ only, unreached, avoid: failed, otherNode });
      const node = slot.node;
      let authorization: string | undefined;
      const attempt: Attempt = { noRetry: false };
      let connected = false;
      let sent = false;
      let failure: RustegonError;
      slot.inFlight++;
      try {
        // With one node, `connectTimeoutMs` alone bounds the wait for its connection.
        const until = this.pool.nodes.length > 1 ? deadline : Infinity;
        if (!(await this.pool.ensureConnected(slot, until, call.signal)) && canMove(node)) {
          // Not left to the call to find out: an import would have consumed its input by then.
          throw new UnavailableError({ ...clientInfo(3002), retryable: true }, `could not connect to ${node.address}`);
        }
        connected = true;
        authorization = await this.auth.authorization(slot, call.signal);
        const md = new grpc.Metadata();
        md.set(REQUEST_ID_HEADER, requestId);
        if (authorization !== undefined) {
          md.set('authorization', authorization);
        }
        const token = call.session?.tokenToSend();
        if (token !== undefined) {
          md.set(CAUSALITY_TOKEN_HEADER, token);
        }
        sent = true;
        const value = await body(slot, md, { deadline }, attempt);
        node.reached();
        return { value, node };
      } catch (e) {
        if (call.signal?.aborted === true) {
          // The caller's cancellation is reported with its own reason (errors-map.yaml header).
          throw call.signal.reason as Error;
        }
        if (isServiceError(e)) {
          failure = errorFromServiceError(e);
        } else if (e instanceof RustegonError) {
          // A failed login (already mapped) follows the same policy.
          failure = e;
        } else {
          throw e;
        }
      } finally {
        slot.inFlight--;
      }
      failed = slot;
      const unreachable = !connected || neverConnected(failure);
      if (unreachable || failure.code === NODE_DRAINING) {
        node.eject();
      } else {
        node.reached();
      }
      if (unreachable) {
        if (unknown !== undefined) {
          // The only node that knew whether the write was applied is gone.
          throw unknown;
        }
        if (!attempt.noRetry && canMove(node)) {
          // Nothing was sent: not a retry, whatever the operation.
          unreached.add(node);
          only = undefined;
          continue;
        }
        unreached.clear();
      }
      if (attempt.noRetry || !(await this.shouldRetry(call, failure, authorization, deadline, ++retries, reauthenticated))) {
        throw failure;
      }
      if (failure.code === 4005) {
        reauthenticated = true;
        retries--;
        continue;
      }
      if (call.kind === 'write' && sent && !unreachable && mayHaveBeenApplied(failure)) {
        only = node;
        unknown = failure;
      }
      otherNode = true;
    }
  }

  private async shouldRetry(
    call: CallSpec,
    failure: RustegonError,
    authorization: string | undefined,
    deadline: number,
    retry: number,
    reauthenticated: boolean,
  ): Promise<boolean> {
    if (failure.code === 4005) {
      // R5: an expired session is cured by a new login, once, outside the retry budget.
      if (reauthenticated || !this.auth.usesSessions) {
        return false;
      }
      this.auth.invalidate(authorization);
      return true;
    }
    const allowed = call.kind === 'read' ? this.settings.retryReads : call.kind === 'write' ? this.settings.retryWrites : false;
    if (!failure.retryable || !allowed || retry > this.settings.maxRetries) {
      return false;
    }
    let delay = backoffMs(retry);
    const after = failure instanceof RateLimitedError ? failure.info.retryAfterMs : undefined;
    if (after !== undefined && after > delay) {
      delay = after;
    }
    // R8: no retry once the backoff would pass the operation's single deadline.
    if (Date.now() + delay >= deadline) {
      return false;
    }
    await delayAtLeast(delay, call.signal);
    return true;
  }
}
