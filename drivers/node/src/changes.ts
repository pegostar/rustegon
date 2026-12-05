// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

/**
 * Change streams and data subscriptions (`ChangeStreamService`; data-model.md §9,
 * FR-CDC-001…005, PD-356).
 *
 * Streams are not resumed automatically: after a failure (also RGN-3001/3002), open a new
 * stream with `resumeAfter` = the last `resumeToken`. The calls are not transactional.
 */

import { create } from '@bufbuild/protobuf';
import {
  ChangeStreamService,
  ConsumeRequestSchema,
  CreateSubscriptionRequestSchema,
  DeleteSubscriptionRequestSchema,
  ListSubscriptionsRequestSchema,
  SubscriptionMode,
  WatchRequestSchema,
  type ChangeEvent as PbChangeEvent,
  type ConsumeRequest,
  type ConsumeResponse,
  type SubscriptionInfo as PbSubscriptionInfo,
  type WatchRequest,
  type WatchResponse,
} from './generated/rustegon/v1/change_stream_pb.js';
import type { Document } from './generated/rustegon/v1/common_pb.js';
import { fromValue } from './builders.ts';
import { decodeDocument, type RDocument } from './codec/index.ts';
import { openBidiStream, openServerStream, type StreamCall } from './transport/calls.ts';
import type { OperationExecutor } from './transport/executor.ts';
import type { ChangeBatch, ChangeEvent, SubscriptionInfo, SubscriptionOptions, WatchOptions } from './options.ts';
import { InvalidArgumentError, InvalidStateError } from './errors/errors.ts';

/** Longest wait of `SubscriptionConsumer.close` for the server to end the call. */
const CLOSE_TIMEOUT_MS = 5_000;

function uint32(value: number | undefined, what: string): number {
  if (value !== undefined && (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff)) {
    throw new InvalidArgumentError(`${what} must be a non-negative integer.`);
  }
  return value ?? 0;
}

function eventOf(e: PbChangeEvent): ChangeEvent {
  const doc = (d: Document | undefined): RDocument | undefined => (d === undefined ? undefined : decodeDocument(d.rdoc));
  const updated = doc(e.updateDescription?.updated);
  const full = doc(e.fullDocument);
  const before = doc(e.fullDocumentBeforeChange);
  return {
    operation: e.op,
    database: e.database,
    collection: e.collection,
    id: fromValue(e.key) ?? null,
    commitTimestamp: { wallNanos: e.commitTs?.wallNs ?? 0n, logical: e.commitTs?.logical ?? 0 },
    ...(updated === undefined ? {} : { updatedFields: updated }),
    removedFields: [...(e.updateDescription?.removed ?? [])],
    ...(full === undefined ? {} : { fullDocument: full }),
    ...(before === undefined ? {} : { fullDocumentBeforeChange: before }),
    reason: e.reason,
    resumeToken: e.resumeToken,
  };
}

/**
 * A running change stream (`collection.watch`, `db.watch`, `client.watch`): the committed
 * changes of the scope in commit order. Read it with `next()`; `close()` (or `await using`)
 * cancels the call. One reader at a time.
 */
export class ChangeStream implements AsyncDisposable {
  private readonly call: StreamCall<WatchRequest, WatchResponse>;
  private token: Uint8Array;

  private constructor(call: StreamCall<WatchRequest, WatchResponse>, token: Uint8Array) {
    this.call = call;
    this.token = token;
  }

  /** @internal Opens the stream on `database`/`collection` (empty = every one). */
  static async open(executor: OperationExecutor, database: string, collection: string, options: WatchOptions | undefined): Promise<ChangeStream> {
    const token = options?.resumeAfter ?? new Uint8Array();
    const request = create(WatchRequestSchema, {
      scope: { database, collection },
      filter: options?.filter ?? '',
      fullDocument: options?.fullDocument ?? false,
      fullDocumentBeforeChange: options?.fullDocumentBeforeChange ?? false,
      resumeToken: token,
      resolvedIntervalMs: uint32(options?.resolvedIntervalMs, 'resolvedIntervalMs'),
    });
    // Opening is idempotent (nothing was delivered yet), so it is retried like a read.
    const call = await executor.openStream({ kind: 'read' }, async (client, md) => {
      const c = openServerStream(client, ChangeStreamService.method.watch, request, md);
      await c.accepted;
      return c;
    });
    return new ChangeStream(call, token);
  }

  /**
   * The next change, or null when the server ended the stream. Waits as long as it takes;
   * `close()` makes a waiting call fail with `InvalidStateError`.
   *
   * @throws the error that ended the stream (RGN-1032 for an expired token, transport errors…),
   * or `InvalidStateError` after `close()`.
   */
  async next(): Promise<ChangeEvent | null> {
    for (;;) {
      const m = await this.call.next(() => new InvalidStateError('The change stream is closed.'));
      if (m === null) {
        return null;
      }
      if (m.item.case === 'event') {
        const e = eventOf(m.item.value);
        this.token = e.resumeToken;
        return e;
      }
      // A resolved checkpoint is not surfaced: it only advances the resume token.
      if (m.item.case === 'resolved') {
        this.token = m.item.value.resumeToken;
      }
    }
  }

  /**
   * The token to resume after: that of the last event `next()` returned, or of a later checkpoint
   * it passed over. Before that the `resumeAfter` of the options, else empty.
   */
  get resumeToken(): Uint8Array {
    return this.token;
  }

  /** Ends the stream (cancels the call); idempotent. */
  close(): Promise<void> {
    this.call.cancel();
    return Promise.resolve();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

function infoOf(i: PbSubscriptionInfo | undefined): SubscriptionInfo {
  const s = i?.spec;
  // The protocol's empty string is "none": the property is then absent.
  const named = (name: string, t: string | undefined): object => (t === undefined || t.length === 0 ? {} : { [name]: t });
  return {
    name: s?.name ?? '',
    ...named('database', s?.scope?.database),
    ...named('collection', s?.scope?.collection),
    ...named('filter', s?.filter),
    fullDocument: s?.fullDocument ?? false,
    fullDocumentBeforeChange: s?.fullDocumentBeforeChange ?? false,
    concurrent: s?.mode === SubscriptionMode.CONCURRENT,
    partitions: s?.partitions ?? 0,
    ackTimeoutMs: s?.ackTimeoutMs ?? 0,
    batchMax: s?.batchMax ?? 0,
    frontiers: [...(i?.frontiers ?? [])],
    createdAtMs: Number(i?.createdAtMs ?? 0n),
  };
}

/** @internal `ChangeStreamService.CreateSubscription`. */
export async function createSubscription(executor: OperationExecutor, name: string, options: SubscriptionOptions | undefined): Promise<SubscriptionInfo> {
  const request = create(CreateSubscriptionRequestSchema, {
    spec: {
      name,
      scope: { database: options?.database ?? '', collection: options?.collection ?? '' },
      filter: options?.filter ?? '',
      fullDocument: options?.fullDocument ?? false,
      fullDocumentBeforeChange: options?.fullDocumentBeforeChange ?? false,
      mode: options?.concurrentPartitions === undefined ? SubscriptionMode.SINGLE : SubscriptionMode.CONCURRENT,
      partitions: uint32(options?.concurrentPartitions, 'concurrentPartitions'),
      ackTimeoutMs: uint32(options?.ackTimeoutMs, 'ackTimeoutMs'),
      batchMax: uint32(options?.batchMax, 'batchMax'),
    },
    startFrom: options?.startAfter ?? new Uint8Array(),
  });
  // DDL: never retried alone (a lost reply would turn into RGN-1031).
  const r = await executor.unary(ChangeStreamService.method.createSubscription, request, { kind: 'none' });
  return infoOf(r.subscription);
}

/** @internal `ChangeStreamService.DeleteSubscription`. */
export async function deleteSubscription(executor: OperationExecutor, name: string): Promise<boolean> {
  const r = await executor.unary(ChangeStreamService.method.deleteSubscription, create(DeleteSubscriptionRequestSchema, { name }), { kind: 'none' });
  return r.deleted;
}

/** @internal `ChangeStreamService.ListSubscriptions`. */
export async function listSubscriptions(executor: OperationExecutor): Promise<SubscriptionInfo[]> {
  const r = await executor.unary(ChangeStreamService.method.listSubscriptions, create(ListSubscriptionsRequestSchema), { kind: 'read' });
  return r.subscriptions.map(infoOf);
}

/**
 * A worker attached to a subscription (`client.consume(name)`): read batches with `next()` and
 * acknowledge them with `ack()`. An acknowledged batch is never delivered again; an
 * unacknowledged one is delivered again (to this or another consumer) after the acknowledgement
 * timeout or when its consumer closes. One reader at a time.
 */
export class SubscriptionConsumer implements AsyncDisposable {
  private readonly call: StreamCall<ConsumeRequest, ConsumeResponse>;
  private closing: Promise<void> | undefined;

  private constructor(call: StreamCall<ConsumeRequest, ConsumeResponse>) {
    this.call = call;
  }

  /** @internal Attaches a worker to the subscription `name`. */
  static async open(executor: OperationExecutor, name: string): Promise<SubscriptionConsumer> {
    const start = create(ConsumeRequestSchema, { msg: { case: 'start', value: { name } } });
    // Never retried alone: each attempt attaches a worker.
    const call = await executor.openStream({ kind: 'none' }, async (client, md) => {
      const c = openBidiStream(client, ChangeStreamService.method.consume, start, md);
      await c.accepted;
      return c;
    });
    return new SubscriptionConsumer(call);
  }

  /**
   * The next batch, or null when the server ended the stream. Waits as long as it takes.
   *
   * @throws the error that ended the stream, or `InvalidStateError` after `close()`.
   */
  async next(): Promise<ChangeBatch | null> {
    const m = await this.call.next(closed);
    return m === null ? null : { id: m.batchId, events: m.events.map(eventOf) };
  }

  /**
   * Acknowledges `batch`: it is never delivered again. The acknowledgement is sent in order on
   * the call; a failure of the call shows on the next `next()`.
   *
   * @throws `InvalidStateError` after `close()` or once the call ended.
   */
  ack(batch: ChangeBatch): Promise<void> {
    if (this.call.isOver) {
      return Promise.reject(closed());
    }
    this.call.write(create(ConsumeRequestSchema, { msg: { case: 'ack', value: { batchId: batch.id } } }));
    return Promise.resolve();
  }

  /**
   * Detaches the worker; idempotent. The request stream is ended and the server's end of the
   * call awaited (at most 5 s), so every acknowledgement sent before is applied; batches that
   * arrive meanwhile are dropped (unacknowledged: delivered again).
   */
  close(): Promise<void> {
    this.closing ??= this.call.finish(CLOSE_TIMEOUT_MS);
    return this.closing;
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

function closed(): InvalidStateError {
  return new InvalidStateError('The subscription consumer is closed.');
}
