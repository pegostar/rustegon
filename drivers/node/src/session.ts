// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

import type * as grpc from '@grpc/grpc-js';
import { CAUSALITY_TOKEN_HEADER } from './transport/calls.ts';
import { InvalidStateError } from './errors/errors.ts';

export interface SessionOptions {
  /** Send the last causality token on later calls (default true). */
  causalConsistency?: boolean;
}

/**
 * A causal-consistency session (R1: pass-through of the `rgn-causality-token` trailer, PD-069;
 * no server-side session). Pass it as `{ session }` in an operation's options.
 */
/** A causality token `1.<wall_ns>.<logical>` as (wall, logical), or undefined when it does not parse. */
function parseToken(token: string): [bigint, bigint] | undefined {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== '1' || !parts.slice(1).every((p) => /^\d+$/.test(p))) {
    return undefined;
  }
  return [BigInt(parts[1] ?? '0'), BigInt(parts[2] ?? '0')];
}

/**
 * Whether `token` is above `current` (PD-768): a session keeps the largest token it saw, so an older
 * answer arriving last does not move it back. A token that does not parse replaces only another
 * that does not.
 * @internal
 */
export function newerToken(token: string, current: string | null): boolean {
  if (current === null) {
    return true;
  }
  const a = parseToken(token);
  const b = parseToken(current);
  if (b === undefined) {
    return true;
  }
  return a !== undefined && (a[0] > b[0] || (a[0] === b[0] && a[1] > b[1]));
}

export class ClientSession {
  readonly causalConsistency: boolean;
  private token: string | null = null;
  private closed = false;

  /** @internal Created by `RustegonClient.startSession`. */
  constructor(options: SessionOptions = {}) {
    this.causalConsistency = options.causalConsistency ?? true;
  }

  /** The last causality token observed, or null. */
  get causalityToken(): string | null {
    return this.token;
  }

  /** @internal */
  tokenToSend(): string | undefined {
    if (this.closed) {
      throw new InvalidStateError('The session is closed.');
    }
    return this.causalConsistency && this.token !== null ? this.token : undefined;
  }

  /** @internal */
  observe(trailers: grpc.Metadata): void {
    const v = trailers.get(CAUSALITY_TOKEN_HEADER)[0];
    if (typeof v === 'string' && v.length > 0 && newerToken(v, this.token)) {
      this.token = v;
    }
  }

  /** Ends the session (idempotent). */
  close(): Promise<void> {
    this.closed = true;
    return Promise.resolve();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
