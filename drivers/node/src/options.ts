// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

import type { ClientSession } from './session.ts';
import type { ReadConsistency, WriteConcern } from './settings.ts';
import type { RDocument, RValue } from './codec/index.ts';
import type { RustegonError } from './errors/errors.ts';

/** Options every operation accepts (dotnet-driver.md §6 per-operation overrides, PD-095, PD-097). */
export interface OperationOptions {
  /** Cancels the operation; the promise rejects with `signal.reason`. */
  signal?: AbortSignal;
  /** One deadline for the whole operation, retries included (retry.yaml R8). */
  timeoutMs?: number;
  /** Causal-consistency session (ignored inside a transaction). */
  session?: ClientSession;
}

export interface ReadOptions extends OperationOptions {
  readConsistency?: ReadConsistency;
  maxStalenessMs?: number;
}

export interface WriteOptions extends OperationOptions {
  writeConcern?: WriteConcern;
}

export interface QueryOptions extends ReadOptions, WriteOptions {
  batchSize?: number;
}

export interface FindOptions extends ReadOptions {
  batchSize?: number;
}

export interface UpdateOptions extends WriteOptions {
  /** Optimistic concurrency: only `Filter.id` operations (`_rev` must match). */
  ifRev?: string;
}

export interface ReplaceOptions extends UpdateOptions {
  /** Insert when no document has the id (needs `Filter.id`). */
  upsert?: boolean;
}

export type DeleteOptions = UpdateOptions;

/**
 * Atomicity of a bulk write (transactions.md §6, FR-BLK-001): `auto` (the default) is one
 * transaction where a failed operation is rolled back alone and reported (RGN-2004 with a hint
 * over the transaction limits); `atomic` is all or nothing (detail `index`); `non_atomic` commits
 * chunks of `chunkSize` operations independently.
 */
export type AtomicMode = 'auto' | 'atomic' | 'non_atomic';

export interface BulkWriteOptions extends WriteOptions {
  /** Stop at the first failed operation (default true). */
  ordered?: boolean;
  /** Atomicity (default `auto`); ignored inside a transaction, which is atomic. */
  atomic?: AtomicMode;
  /** Operations per committed chunk with `non_atomic` (default: the server's, 1000). */
  chunkSize?: number;
}

/**
 * Target of a bulk import (FR-BLK-002): `create` (the default) needs an absent collection;
 * `replace_empty` an existing, empty one, replaced by one with the same options, indexes and
 * validator.
 */
export type ImportTarget = 'create' | 'replace_empty';

/** Options of `Collection.importDocuments` (FR-BLK-002, PD-328). */
export interface ImportOptions extends OperationOptions {
  /** Default `create`. */
  target?: ImportTarget;
  /** The server gives documents without `_id` a generated ObjectId (default true); else RGN-1001. */
  generateIds?: boolean;
  /** Skip the collection's validator (default false; needs `restore` on `cluster`). */
  skipValidation?: boolean;
  /** RDoc bytes per streamed batch, 1…4194304 (default 1048576); a larger document goes alone. */
  batchBytes?: number;
}

/** A hybrid logical clock timestamp (HlcTimestamp of the protocol). */
export interface HlcTimestamp {
  /** Physical component, nanoseconds since the Unix epoch. */
  readonly wallNanos: bigint;
  readonly logical: number;
}

export interface ImportResult {
  /** Documents imported. */
  readonly documents: number;
  /** Bytes of the stored documents (RDoc). */
  readonly bytes: number;
  /** Every imported document is visible at this timestamp and above, none below. */
  readonly visibleAt: HlcTimestamp;
}

export interface CreateDatabaseOptions extends OperationOptions {
  ifNotExists?: boolean;
}

export interface DropOptions extends OperationOptions {
  ifExists?: boolean;
}

export type ValidationLevel = 'off' | 'strict' | 'moderate';
export type ValidationAction = 'error' | 'warn';

/** A collection validator (data-model.md §5): the JSON Schema text, level and action. */
export interface CollectionValidator {
  /** The `$jsonSchema` object as JSON text (it may hold `$`-prefixed keywords). */
  jsonSchema: string;
  level?: ValidationLevel;
  action?: ValidationAction;
}

export interface CreateCollectionOptions extends OperationOptions {
  ifNotExists?: boolean;
  validator?: CollectionValidator;
}

export interface CreateIndexOptions extends OperationOptions {
  unique?: boolean;
}

export type IsolationLevel = 'serializable' | 'snapshot' | 'read_committed';

export interface TransactionOptions {
  isolation?: IsolationLevel;
  readOnly?: boolean;
  /** `withTransaction` retries until this much time has passed (default 2 min, transactions.md §5). */
  maxRetryTimeMs?: number;
  /** Name shown by `SHOW TRANSACTIONS`, at most 128 bytes (else RGN-1001). */
  label?: string;
  writeConcern?: WriteConcern;
  /** Sent for read-only transactions only (followers serve read-only transactions). */
  readConsistency?: ReadConsistency;
  maxStalenessMs?: number;
  signal?: AbortSignal;
}

export interface ServerInfo {
  readonly serverVersion: string;
  readonly protocolVersion: string;
  /** Feature flags (`GetServerInfo.features`): deferred APIs come back gated on these (PD-069). */
  readonly features: readonly string[];
  readonly nodeAddresses: readonly string[];
}

export interface InsertOneResult {
  readonly insertedId: RValue;
}

export interface InsertManyResult {
  readonly insertedIds: readonly RValue[];
}

/** By-id writes report `UpdateResponse.matched/modified`; statements report `docs_affected` as both. */
export interface UpdateResult {
  readonly matchedCount: number;
  readonly modifiedCount: number;
  readonly upsertedId?: RValue;
}

export interface DeleteResult {
  readonly deletedCount: number;
}

export interface BulkWriteError {
  readonly index: number;
  readonly error: RustegonError;
  readonly message: string;
}

export interface BulkWriteResult {
  readonly insertedCount: number;
  readonly matchedCount: number;
  readonly modifiedCount: number;
  readonly deletedCount: number;
  /** Per-operation failures (the call itself does not throw for them). */
  readonly errors: readonly BulkWriteError[];
}

export type IndexState = 'building' | 'ready' | 'failed' | 'hidden';

export interface IndexDescription {
  readonly name: string;
  readonly keys: readonly { readonly path: string; readonly descending: boolean }[];
  readonly unique: boolean;
  readonly state: IndexState;
  readonly error?: string;
}

/** A document counter (data-model.md §10); `value` null = never incremented (or deleted). */
export interface CounterValue {
  readonly name: string;
  readonly value: bigint | null;
}

export interface ListRevisionsOptions extends OperationOptions {
  /** At most this many revisions (newest first). */
  readonly limit?: number;
}

/** The result of `Collection.revert` (data-model.md §11). */
export interface RevertResult<T> {
  /** The new version (a new `_rev`). */
  readonly document: T;
  /** The document had been deleted and was inserted again. */
  readonly inserted: boolean;
}

/** Options of a change stream (`watch`; data-model.md §9, PD-356). */
export interface WatchOptions {
  /** RGQL predicate over the event document, e.g. `op = 'update' AND fullDocument.status = 'paid'`. */
  filter?: string;
  /** Deliver the document after the change (`insert`, `update`). */
  fullDocument?: boolean;
  /** Deliver the document before the change (`update`, `delete`). */
  fullDocumentBeforeChange?: boolean;
  /** Resume after this token; absent: from now. */
  resumeAfter?: Uint8Array;
  /** Checkpoint interval (absent: the server's default, 1 s; at most 60 s). */
  resolvedIntervalMs?: number;
}

/** A committed change of one document. */
export interface ChangeEvent {
  /** `insert`, `update` or `delete`. */
  readonly operation: string;
  readonly database: string;
  readonly collection: string;
  /** The document's `_id`. */
  readonly id: RValue;
  /** Commit timestamp of the change. */
  readonly commitTimestamp: HlcTimestamp;
  /** `update`: the fields set, with their new values. */
  readonly updatedFields?: RDocument;
  /** `update`: the paths removed. */
  readonly removedFields: readonly string[];
  /** The document after the change, when asked for. */
  readonly fullDocument?: RDocument;
  /** The document before the change, when asked for. */
  readonly fullDocumentBeforeChange?: RDocument;
  /** `user`, or `ttl` for a document deleted by expiry. */
  readonly reason: string;
  /** Resumes after this event. */
  readonly resumeToken: Uint8Array;
}

/** Definition of a subscription (`client.createSubscription`). */
export interface SubscriptionOptions {
  /** Database of the scope; absent: the whole cluster. */
  database?: string;
  /** Collection of the scope; absent: the whole database. */
  collection?: string;
  /** RGQL predicate over the event document. */
  filter?: string;
  /** Deliver the document after the change. */
  fullDocument?: boolean;
  /** Deliver the document before the change. */
  fullDocumentBeforeChange?: boolean;
  /**
   * Set: `concurrent` mode with this many partitions (0 = the server's default, 8), several
   * consumers at a time, order kept per document. Absent: `single` mode, total order.
   */
  concurrentPartitions?: number;
  /** Time before an unacknowledged batch is delivered again (absent: 60 s). */
  ackTimeoutMs?: number;
  /** Events per batch (absent: 4096, the maximum). */
  batchMax?: number;
  /** Start after this resume token; absent: from now. */
  startAfter?: Uint8Array;
}

/** A subscription as the server stores it. */
export interface SubscriptionInfo {
  readonly name: string;
  /** Database of the scope (absent: the cluster). */
  readonly database?: string;
  /** Collection of the scope (absent: the database). */
  readonly collection?: string;
  readonly filter?: string;
  readonly fullDocument: boolean;
  readonly fullDocumentBeforeChange: boolean;
  /** `concurrent` mode (else `single`). */
  readonly concurrent: boolean;
  /** Partitions (1 in `single` mode). */
  readonly partitions: number;
  readonly ackTimeoutMs: number;
  readonly batchMax: number;
  /** The acknowledged position of each partition, as resume tokens. */
  readonly frontiers: readonly Uint8Array[];
  /** Creation time, Unix milliseconds. */
  readonly createdAtMs: number;
}

/** A batch of a subscription; acknowledge it with `SubscriptionConsumer.ack`. */
export interface ChangeBatch {
  /** Batch id (the same when the batch is delivered again). */
  readonly id: bigint;
  /** The events, at most the subscription's `batchMax`. */
  readonly events: readonly ChangeEvent[];
}
