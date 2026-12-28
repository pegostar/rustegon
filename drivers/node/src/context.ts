// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

import { create } from '@bufbuild/protobuf';
import { QueryService, type ExecuteRequest, type ResultBatch, ResultBatchSchema } from './generated/rustegon/v1/query_pb.js';
import { ReadConsistencySchema, ReadConsistencyLevel, WriteConcern as PbWriteConcern, type ReadConsistency as PbReadConsistency } from './generated/rustegon/v1/common_pb.js';
import type { CallSpec, Located, OperationExecutor, OperationKind } from './transport/executor.ts';
import type { OperationOptions, ReadOptions, WriteOptions } from './options.ts';
import type { ReadConsistency, WriteConcern } from './settings.ts';
import { InvalidArgumentError } from './errors/errors.ts';
import type { Transaction } from './transaction.ts';

/** The executor, database and (optional) transaction an operation runs in. */
export class Context {
  readonly executor: OperationExecutor;
  readonly database: string;
  readonly transaction: Transaction | undefined;

  constructor(executor: OperationExecutor, database: string, transaction?: Transaction) {
    if (typeof database !== 'string' || database.length === 0) {
      throw new InvalidArgumentError('A database name is required.');
    }
    this.executor = executor;
    this.database = database;
    this.transaction = transaction;
  }

  /** The transaction id for a request; throws when the transaction is closed. */
  get txnId(): string | undefined {
    return this.transaction?.idForOperation();
  }

  /** Inside a transaction nothing is retried alone, sessions do not apply (R2) and its node serves every call (R9). */
  spec(kind: OperationKind, options?: OperationOptions): CallSpec {
    this.executor.throwIfClosed();
    if (options?.timeoutMs !== undefined && (!Number.isInteger(options.timeoutMs) || options.timeoutMs <= 0)) {
      throw new InvalidArgumentError('timeoutMs must be a positive integer.');
    }
    return this.transaction === undefined
      ? { kind, timeoutMs: options?.timeoutMs, session: options?.session, signal: options?.signal }
      : { kind: 'none', timeoutMs: options?.timeoutMs, signal: options?.signal, only: this.transaction.node };
  }

  /** The read consistency of a non-transactional read (settings, overridden per operation). */
  consistency(options?: ReadOptions): PbReadConsistency | undefined {
    return this.transaction === undefined
      ? consistencyOf(this.executor, options?.readConsistency, options?.maxStalenessMs, options?.session?.causalityToken ?? undefined)
      : undefined;
  }

  /** The write concern of a non-transactional write (inside a transaction `Begin` carries it). */
  writeOptions(options?: WriteOptions): { writeConcern: PbWriteConcern } | undefined {
    return this.transaction === undefined ? { writeConcern: concernOf(this.executor, options?.writeConcern) } : undefined;
  }

  throwIfTransactional(what: string): void {
    if (this.transaction !== undefined) {
      throw new InvalidArgumentError(`${what} is not transactional; run it on a handle of client.db().`);
    }
  }

  /** `QueryService.Execute`: every streamed batch, and the node that has the rest. */
  async execute(request: ExecuteRequest, spec: CallSpec): Promise<Located<ResultBatch[]>> {
    const txn = this.txnId;
    if (txn !== undefined) {
      request.txnId = txn;
    }
    const { value, node } = await this.executor.serverStream(QueryService.method.execute, request, spec);
    return { value: value.map((r) => r.batch ?? create(ResultBatchSchema)), node };
  }
}

/** The proto level of a read consistency; the aliases are levels of consistency.md §2 (§4). */
export function levelOf(level: ReadConsistency): ReadConsistencyLevel {
  switch (level) {
    case 'bounded_staleness':
      return ReadConsistencyLevel.BOUNDED_STALENESS;
    case 'follower':
    case 'one':
    case 'local_one':
      return ReadConsistencyLevel.FOLLOWER;
    case 'session':
      return ReadConsistencyLevel.SESSION;
    case 'snapshot':
      return ReadConsistencyLevel.SNAPSHOT;
    default:
      return ReadConsistencyLevel.LINEARIZABLE;
  }
}

/** The write concern a client-wide alias selects (consistency.md §4): `all` for `each_quorum`/`all`. */
export function aliasConcern(level: ReadConsistency | null | undefined): WriteConcern | undefined {
  return level === 'each_quorum' || level === 'all' ? 'all' : undefined;
}

export function consistencyOf(
  executor: OperationExecutor,
  level: ReadConsistency | undefined,
  maxStalenessMs: number | undefined,
  sessionToken?: string,
): PbReadConsistency | undefined {
  const effective = level ?? executor.settings.readConsistency ?? undefined;
  if (effective === undefined) {
    return undefined;
  }
  const staleness = maxStalenessMs ?? executor.settings.maxStalenessMs ?? undefined;
  if (effective === 'bounded_staleness' && staleness === undefined) {
    throw new InvalidArgumentError("readConsistency 'bounded_staleness' needs maxStalenessMs.");
  }
  if (staleness !== undefined && (!Number.isFinite(staleness) || staleness <= 0)) {
    throw new InvalidArgumentError('maxStalenessMs must be positive.');
  }
  const proto = levelOf(effective);
  const c = create(ReadConsistencySchema, { level: proto });
  const bounded = proto === ReadConsistencyLevel.BOUNDED_STALENESS || proto === ReadConsistencyLevel.FOLLOWER;
  if (bounded && staleness !== undefined) {
    c.maxStalenessMs = Math.min(0xffff_ffff, Math.ceil(staleness));
  }
  if (proto === ReadConsistencyLevel.SNAPSHOT && sessionToken !== undefined) {
    c.at = sessionToken;
  }
  return c;
}

export function concernOf(executor: OperationExecutor, concern: WriteConcern | undefined): PbWriteConcern {
  switch (concern ?? executor.settings.writeConcern ?? aliasConcern(executor.settings.readConsistency)) {
    case 'majority':
      return PbWriteConcern.MAJORITY;
    case 'all':
      return PbWriteConcern.ALL;
    default:
      return PbWriteConcern.UNSPECIFIED;
  }
}
