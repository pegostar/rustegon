// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

/**
 * Thin promise wrappers over @grpc/grpc-js generic calls with protobuf-es messages, and the
 * mapping of a failed call to the driver's error hierarchy (protocol.md §7, errors-map.yaml).
 */

import * as grpc from '@grpc/grpc-js';
import { fromBinary, toBinary, type DescMessage, type DescMethod, type MessageShape } from '@bufbuild/protobuf';
import { BinaryReader } from '@bufbuild/protobuf/wire';
import { ErrorDetailSchema } from '../generated/rustegon/v1/error_pb.js';
import { codeName, errorFromInfo, errorFromTransport, type RustegonError } from '../errors/errors.ts';

export const REQUEST_ID_HEADER = 'rgn-request-id';
export const CAUSALITY_TOKEN_HEADER = 'rgn-causality-token';
const STATUS_DETAILS_HEADER = 'grpc-status-details-bin';
const ERROR_DETAIL_TYPE = 'type.googleapis.com/rustegon.v1.ErrorDetail';

/** The gRPC path of a protobuf-es method descriptor. */
export function pathOf(method: DescMethod): string {
  return `/${method.parent.typeName}/${method.name}`;
}

function serializer<D extends DescMessage>(schema: D): (value: MessageShape<D>) => Buffer {
  return (value) => {
    const bytes = toBinary(schema, value);
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  };
}

function deserializer<D extends DescMessage>(schema: D): (value: Buffer) => MessageShape<D> {
  return (value) => fromBinary(schema, value);
}

export interface CallResult<T> {
  readonly value: T;
  readonly trailers: grpc.Metadata;
}

/** A unary call; resolves with the response and the trailers once the status is OK. */
export function unaryCall<I extends DescMessage, O extends DescMessage>(
  client: grpc.Client,
  method: DescMethod & { input: I; output: O },
  request: MessageShape<I>,
  metadata: grpc.Metadata,
  options: grpc.CallOptions,
  signal?: AbortSignal,
): Promise<CallResult<MessageShape<O>>> {
  return new Promise((resolve, reject) => {
    let value: MessageShape<O> | undefined;
    const call = client.makeUnaryRequest(
      pathOf(method),
      serializer(method.input),
      deserializer(method.output),
      request,
      metadata,
      options,
      (err, response) => {
        signal?.removeEventListener('abort', onAbort);
        if (err !== null) {
          reject(err);
        } else {
          value = response;
        }
      },
    );
    // grpc-js reports the trailers (causality token) on 'status', after the callback.
    call.on('status', (status: grpc.StatusObject) => {
      if (status.code === grpc.status.OK && value !== undefined) {
        resolve({ value, trailers: status.metadata });
      }
    });
    const onAbort = (): void => call.cancel();
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/** A server-streaming call, read to the end (the Execute stream of a query is small: one batch). */
export function serverStreamCall<I extends DescMessage, O extends DescMessage>(
  client: grpc.Client,
  method: DescMethod & { input: I; output: O },
  request: MessageShape<I>,
  metadata: grpc.Metadata,
  options: grpc.CallOptions,
  received: MessageShape<O>[],
  signal?: AbortSignal,
): Promise<grpc.Metadata> {
  return new Promise((resolve, reject) => {
    const call = client.makeServerStreamRequest(pathOf(method), serializer(method.input), deserializer(method.output), request, metadata, options);
    const onAbort = (): void => call.cancel();
    signal?.addEventListener('abort', onAbort, { once: true });
    // `received` is filled in place: a stream that delivered a batch before failing must not be
    // retried (retry.yaml R3), so the caller needs to know even when the promise rejects.
    call.on('data', (m: MessageShape<O>) => received.push(m));
    call.on('error', (e: Error) => {
      signal?.removeEventListener('abort', onAbort);
      reject(e);
    });
    call.on('status', (status: grpc.StatusObject) => {
      if (status.code === grpc.status.OK) {
        signal?.removeEventListener('abort', onAbort);
        resolve(status.metadata);
      }
    });
  });
}

/**
 * A client-streaming call: writes `requests` (pulled lazily, honouring backpressure) and resolves
 * with the single response. A failure of `requests` itself (the caller's iterable, an encoding
 * error) cancels the call and rejects with that error; a failed call stops pulling `requests`.
 */
export function clientStreamCall<I extends DescMessage, O extends DescMessage>(
  client: grpc.Client,
  method: DescMethod & { input: I; output: O },
  requests: AsyncIterable<MessageShape<I>>,
  metadata: grpc.Metadata,
  options: grpc.CallOptions,
  signal?: AbortSignal,
): Promise<CallResult<MessageShape<O>>> {
  return new Promise((resolve, reject) => {
    let value: MessageShape<O> | undefined;
    let finished = false;
    // Wakes the writer waiting for 'drain' (also when the call ends, or it would wait forever).
    let wake: (() => void) | undefined;
    const call = client.makeClientStreamRequest(pathOf(method), serializer(method.input), deserializer(method.output), metadata, options, (err, response) => {
      finished = true;
      signal?.removeEventListener('abort', onAbort);
      wake?.();
      if (err !== null) {
        reject(err);
      } else {
        value = response;
      }
    });
    call.on('status', (status: grpc.StatusObject) => {
      if (status.code === grpc.status.OK && value !== undefined) {
        resolve({ value, trailers: status.metadata });
      }
    });
    call.on('drain', () => wake?.());
    const onAbort = (): void => call.cancel();
    signal?.addEventListener('abort', onAbort, { once: true });
    void (async () => {
      try {
        for await (const request of requests) {
          if (finished) {
            return;
          }
          if (!call.write(request) && !finished) {
            await new Promise<void>((r) => (wake = r));
            wake = undefined;
          }
        }
        if (!finished) {
          call.end();
        }
      } catch (e) {
        // Reject first: the cancellation's own CANCELLED status must not hide the real cause.
        reject(e as Error);
        call.cancel();
      }
    })();
  });
}

/** True for an error object raised by grpc-js for a call. */
export function isServiceError(e: unknown): e is grpc.ServiceError {
  return e instanceof Error && typeof (e as Partial<grpc.ServiceError>).code === 'number' && 'metadata' in e;
}

const STATUS_NAMES = new Map<number, string>(
  Object.entries(grpc.status)
    .filter((entry): entry is [string, number] => typeof entry[1] === 'number')
    .map(([name, code]) => [code, name]),
);

/** The gRPC status name of a code (`UNAVAILABLE`, …). */
export function statusName(code: number): string {
  return STATUS_NAMES.get(code) ?? 'UNKNOWN';
}

/**
 * The driver error of a failed call: the class from `ErrorDetail.code` when the server packed
 * one into `grpc-status-details-bin`, else the transport fallback of the status (errors-map.yaml).
 */
export function errorFromServiceError(e: grpc.ServiceError): RustegonError {
  const message = e.details.length > 0 ? e.details : statusName(e.code);
  const detail = errorDetailOf(e.metadata);
  if (detail !== undefined) {
    return errorFromInfo(
      {
        code: detail.code,
        name: detail.name.length > 0 ? detail.name : codeName(detail.code),
        retryable: detail.retryable,
        committed: detail.committed,
        details: Object.keys(detail.details).length === 0 ? undefined : { ...detail.details },
        traceId: detail.traceId.length > 0 ? detail.traceId : undefined,
        retryAfterMs: detail.retryAfterMs,
      },
      message,
      e,
    );
  }
  return errorFromTransport(statusName(e.code), message, e);
}

/** Whether the server answered with an ErrorDetail (else the failure is the transport's or the driver's). */
export function hasErrorDetail(e: RustegonError): boolean {
  return isServiceError(e.cause) && errorDetailOf(e.cause.metadata) !== undefined;
}

/**
 * Whether a call failed because its channel had no connection, so that nothing was sent. grpc-js
 * has no status of its own for it: its channel answers UNAVAILABLE with one of these two texts
 * when it has no connection to put the call on, and never for a call already on one
 * (`Connection dropped`, `read ECONNRESET`…). Every other text counts as sent.
 */
export function neverConnected(e: RustegonError): boolean {
  return isServiceError(e.cause) && e.cause.code === grpc.status.UNAVAILABLE && !hasErrorDetail(e) && /^(No connection established|Name resolution failed)/.test(e.cause.details);
}

/** The packed ErrorDetail of a `google.rpc.Status` trailer, or undefined (absent or corrupt). */
export function errorDetailOf(metadata: grpc.Metadata | undefined) {
  const raw = metadata?.get(STATUS_DETAILS_HEADER)[0];
  if (raw === undefined) {
    return undefined;
  }
  const bytes = typeof raw === 'string' ? Buffer.from(raw, 'base64') : raw;
  try {
    // google.rpc.Status: 1 code, 2 message, 3 repeated Any {1 type_url, 2 value}. Decoded by hand
    // so the driver needs no googleapis protos for one message.
    const reader = new BinaryReader(bytes);
    while (reader.pos < reader.len) {
      const [field, wire] = reader.tag();
      if (field === 3) {
        const any = new BinaryReader(reader.bytes());
        let typeUrl = '';
        let value: Uint8Array | undefined;
        while (any.pos < any.len) {
          const [f, w] = any.tag();
          if (f === 1) {
            typeUrl = any.string();
          } else if (f === 2) {
            value = any.bytes();
          } else {
            any.skip(w);
          }
        }
        if (typeUrl === ERROR_DETAIL_TYPE && value !== undefined) {
          return fromBinary(ErrorDetailSchema, value);
        }
      } else {
        reader.skip(wire);
      }
    }
  } catch {
    // A corrupt trailer must not hide the original failure: fall back to the status code.
  }
  return undefined;
}

/** A UUIDv7 (RFC 9562) for `rgn-request-id`: time-ordered, so server logs sort by arrival. */
export function newRequestId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const ms = Date.now();
  // 48-bit big-endian millisecond timestamp.
  bytes[0] = Math.floor(ms / 2 ** 40) & 0xff;
  bytes[1] = Math.floor(ms / 2 ** 32) & 0xff;
  bytes[2] = (ms >>> 24) & 0xff;
  bytes[3] = (ms >>> 16) & 0xff;
  bytes[4] = (ms >>> 8) & 0xff;
  bytes[5] = ms & 0xff;
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x70;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Buffer.from(bytes).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * The response side of a long-lived streaming call (change streams, subscription consumers) as
 * a pull queue: one message per `next()`, the transport paused while a message waits, so a slow
 * reader does not buffer the stream. One reader at a time.
 */
export class StreamCall<I, O> {
  /** Settles when the server accepted the call (response headers) or refused it. */
  readonly accepted: Promise<void>;
  private readonly ended: Promise<void>;
  private readonly call: grpc.ClientReadableStream<O> | grpc.ClientDuplexStream<I, O>;
  private readonly queue: O[] = [];
  private end: { error?: Error } | undefined;
  private wake: (() => void) | undefined;
  private released = false;

  constructor(call: grpc.ClientReadableStream<O> | grpc.ClientDuplexStream<I, O>) {
    this.call = call;
    let ended: () => void = () => undefined;
    this.ended = new Promise((resolve) => (ended = resolve));
    this.accepted = new Promise((resolve, reject) => {
      call.on('metadata', () => resolve());
      // grpc-js emits 'error' before 'status': a refused call rejects, an accepted one ignores it.
      call.on('error', (e: Error) => {
        this.end ??= { error: e };
        reject(e);
        this.wake?.();
      });
      call.on('status', () => {
        resolve();
        ended();
      });
    });
    call.on('data', (m: O) => {
      if (!this.released) {
        this.queue.push(m);
        call.pause();
        this.wake?.();
      }
    });
    call.on('end', () => {
      this.end ??= {};
      this.wake?.();
    });
  }

  /** True once the call ended (cleanly or not) or was released. */
  get isOver(): boolean {
    return this.released || this.end !== undefined;
  }

  /**
   * The next message, or null at the clean end of the stream; throws the driver error of a failed
   * call, and `closed()` once the stream was released (also while waiting).
   */
  async next(closed: () => Error): Promise<O | null> {
    for (;;) {
      if (this.released) {
        throw closed();
      }
      const m = this.queue.shift();
      if (m !== undefined) {
        return m;
      }
      if (this.end !== undefined) {
        if (this.end.error === undefined) {
          return null;
        }
        throw isServiceError(this.end.error) ? errorFromServiceError(this.end.error) : this.end.error;
      }
      this.call.resume();
      await new Promise<void>((r) => (this.wake = r));
      this.wake = undefined;
    }
  }

  /** Sends a request message (bidirectional calls). */
  write(message: I): void {
    (this.call as grpc.ClientDuplexStream<I, O>).write(message);
  }

  /** Cancels the call and drops what it buffered; idempotent. */
  cancel(): void {
    this.released = true;
    this.queue.length = 0;
    this.call.cancel();
    this.wake?.();
  }

  /**
   * Ends the request stream and waits at most `timeoutMs` for the server to end the call (so
   * what was written before is processed), dropping the messages that arrive; then cancels.
   */
  async finish(timeoutMs: number): Promise<void> {
    this.released = true;
    this.queue.length = 0;
    this.wake?.();
    (this.call as grpc.ClientDuplexStream<I, O>).end();
    this.call.resume();
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([this.ended, new Promise<void>((r) => (timer = setTimeout(r, timeoutMs)))]);
    clearTimeout(timer);
    this.call.cancel();
  }
}

/** Starts a server-streaming call without a deadline: it runs until it is cancelled. */
export function openServerStream<I extends DescMessage, O extends DescMessage>(
  client: grpc.Client,
  method: DescMethod & { input: I; output: O },
  request: MessageShape<I>,
  metadata: grpc.Metadata,
): StreamCall<MessageShape<I>, MessageShape<O>> {
  return new StreamCall(client.makeServerStreamRequest(pathOf(method), serializer(method.input), deserializer(method.output), request, metadata, {}));
}

/** Starts a bidirectional call without a deadline and writes its first request message. */
export function openBidiStream<I extends DescMessage, O extends DescMessage>(
  client: grpc.Client,
  method: DescMethod & { input: I; output: O },
  first: MessageShape<I>,
  metadata: grpc.Metadata,
): StreamCall<MessageShape<I>, MessageShape<O>> {
  const call = client.makeBidiStreamRequest(pathOf(method), serializer(method.input), deserializer(method.output), metadata, {});
  const stream = new StreamCall<MessageShape<I>, MessageShape<O>>(call);
  call.write(first);
  return stream;
}
