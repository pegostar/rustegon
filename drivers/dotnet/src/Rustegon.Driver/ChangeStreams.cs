// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Rustegon.Driver;

/// <summary>Options of <c>WatchAsync</c> (dotnet-driver.md §10, data-model.md §9).</summary>
public sealed class ChangeStreamOptions
{
    /// <summary>RGQL predicate over the event document, e.g. <c>op = 'update' AND fullDocument.status = 'paid'</c>; null = every change.</summary>
    public string? Filter { get; set; }

    /// <summary>Deliver the document after the change (<c>insert</c>, <c>update</c>).</summary>
    public bool FullDocument { get; set; }

    /// <summary>Deliver the document before the change (<c>update</c>, <c>delete</c>).</summary>
    public bool FullDocumentBeforeChange { get; set; }

    /// <summary>Resume after this token (<see cref="IChangeStream.ResumeToken"/>, <see cref="ChangeEvent.ResumeToken"/>); null = from now.</summary>
    public ReadOnlyMemory<byte>? ResumeAfter { get; set; }

    /// <summary>Checkpoint interval; null = the server's default (1 s; at most 60 s).</summary>
    public TimeSpan? ResolvedInterval { get; set; }
}

/// <summary>A committed change of one document (data-model.md §9).</summary>
/// <param name="Operation"><c>insert</c>, <c>update</c> or <c>delete</c>.</param>
/// <param name="Database">Database.</param>
/// <param name="Collection">Collection.</param>
/// <param name="Id">The document's <c>_id</c>.</param>
/// <param name="CommitTimestamp">Commit timestamp of the change.</param>
/// <param name="UpdatedFields"><c>update</c>: the fields set, with their new values; else null.</param>
/// <param name="RemovedFields"><c>update</c>: the paths removed; else empty.</param>
/// <param name="FullDocument">The document after the change, when asked for.</param>
/// <param name="FullDocumentBeforeChange">The document before the change, when asked for.</param>
/// <param name="Reason"><c>user</c>, or <c>ttl</c> for a document deleted by expiry.</param>
/// <param name="ResumeToken">Resumes after this event (not a secret).</param>
public sealed record ChangeEvent(
    string Operation,
    string Database,
    string Collection,
    RDocValue Id,
    HlcTimestamp CommitTimestamp,
    RDocument? UpdatedFields,
    IReadOnlyList<string> RemovedFields,
    RDocument? FullDocument,
    RDocument? FullDocumentBeforeChange,
    string Reason,
    ReadOnlyMemory<byte> ResumeToken);

/// <summary>
/// A running change stream (dotnet-driver.md §10): the committed changes of its scope in commit
/// order. It is open on the server when <c>WatchAsync</c> returns, so a later write is delivered.
/// Not resumed automatically (PD-356): after a failure open a new stream with
/// <see cref="ChangeStreamOptions.ResumeAfter"/> = <see cref="ResumeToken"/>. One reader at a time.
/// <see cref="IAsyncDisposable.DisposeAsync"/> cancels the call (idempotent).
/// </summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix", Justification = "The name is fixed by the Driver Conceptual Model (drivers/conformance/model.yaml).")]
public interface IChangeStream : IAsyncDisposable
{
    /// <summary>
    /// The token to resume after (no I/O): that of the last event <see cref="NextAsync"/> returned,
    /// or of a later checkpoint it passed over; before that <see cref="ChangeStreamOptions.ResumeAfter"/>, else empty.
    /// </summary>
    ReadOnlyMemory<byte> ResumeToken { get; }

    /// <summary>Waits for the next change, as long as it takes.</summary>
    /// <param name="cancellationToken">Cancellation; it also ends the stream (the call is cancelled).</param>
    /// <returns>The change, or null when the server ended the stream.</returns>
    /// <exception cref="RustegonException">The error that ended the stream (RGN-1032 for an expired token, transport errors, …).</exception>
    /// <exception cref="ObjectDisposedException">The stream was disposed.</exception>
    Task<ChangeEvent?> NextAsync(CancellationToken cancellationToken = default);
}

/// <summary>Definition of a subscription (<c>RustegonClient.CreateSubscriptionAsync</c>).</summary>
public sealed class SubscriptionOptions
{
    /// <summary>Database of the scope; null = the whole cluster.</summary>
    public string? Database { get; set; }

    /// <summary>Collection of the scope; null = the whole database.</summary>
    public string? Collection { get; set; }

    /// <summary>RGQL predicate over the event document; null = every change.</summary>
    public string? Filter { get; set; }

    /// <summary>Deliver the document after the change.</summary>
    public bool FullDocument { get; set; }

    /// <summary>Deliver the document before the change.</summary>
    public bool FullDocumentBeforeChange { get; set; }

    /// <summary>
    /// A value = <c>concurrent</c> mode with that many partitions (0 = the server's default, 8):
    /// several consumers at a time, order kept per document. Null = <c>single</c> mode, total order.
    /// </summary>
    public int? ConcurrentPartitions { get; set; }

    /// <summary>Time before an unacknowledged batch is delivered again; null = the server's default (60 s).</summary>
    public TimeSpan? AckTimeout { get; set; }

    /// <summary>Events per batch; null = the server's default (4096, the maximum).</summary>
    public int? BatchMax { get; set; }

    /// <summary>Start after this resume token; null = from now.</summary>
    public ReadOnlyMemory<byte>? StartAfter { get; set; }
}

/// <summary>A subscription as the server stores it.</summary>
/// <param name="Name">Name.</param>
/// <param name="Database">Database of the scope (null: the cluster).</param>
/// <param name="Collection">Collection of the scope (null: the database).</param>
/// <param name="Filter">Filter, or null.</param>
/// <param name="FullDocument">Delivers the document after the change.</param>
/// <param name="FullDocumentBeforeChange">Delivers the document before the change.</param>
/// <param name="Concurrent"><c>concurrent</c> mode (else <c>single</c>).</param>
/// <param name="Partitions">Partitions (1 in <c>single</c> mode).</param>
/// <param name="AckTimeout">Acknowledgement timeout.</param>
/// <param name="BatchMax">Events per batch.</param>
/// <param name="Frontiers">The acknowledged position of each partition, as resume tokens.</param>
/// <param name="CreatedAtMs">Creation time, Unix milliseconds.</param>
public sealed record SubscriptionInfo(
    string Name,
    string? Database,
    string? Collection,
    string? Filter,
    bool FullDocument,
    bool FullDocumentBeforeChange,
    bool Concurrent,
    int Partitions,
    TimeSpan AckTimeout,
    int BatchMax,
    IReadOnlyList<ReadOnlyMemory<byte>> Frontiers,
    long CreatedAtMs);

/// <summary>A batch of a subscription; acknowledge it with <see cref="ISubscriptionConsumer.AckAsync"/>.</summary>
/// <param name="Id">Batch id (the same when the batch is delivered again).</param>
/// <param name="Events">The events, at most the subscription's <see cref="SubscriptionInfo.BatchMax"/>.</param>
public sealed record ChangeBatch(ulong Id, IReadOnlyList<ChangeEvent> Events);

/// <summary>
/// A worker attached to a subscription (<c>RustegonClient.ConsumeAsync</c>). An acknowledged
/// batch is never delivered again; an unacknowledged one is delivered again (to this or another
/// consumer) after the acknowledgement timeout or when its consumer closes. One caller at a time.
/// <see cref="IAsyncDisposable.DisposeAsync"/> detaches the worker (idempotent): it ends the
/// request stream and waits at most 5 s for the server to end the call, so every acknowledgement
/// sent before is applied; batches that arrive meanwhile are dropped (unacknowledged).
/// </summary>
public interface ISubscriptionConsumer : IAsyncDisposable
{
    /// <summary>Waits for the next batch, as long as it takes.</summary>
    /// <param name="cancellationToken">Cancellation; it also ends the consumer (the call is cancelled).</param>
    /// <returns>The batch, or null when the server ended the stream.</returns>
    /// <exception cref="RustegonException">The error that ended the stream.</exception>
    /// <exception cref="ObjectDisposedException">The consumer was disposed.</exception>
    Task<ChangeBatch?> NextAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Acknowledges <paramref name="batch"/>: it is never delivered again. The acknowledgement is
    /// sent in order on the call; a failure of the call shows on the next <see cref="NextAsync"/>.
    /// </summary>
    /// <param name="batch">A batch this consumer returned.</param>
    /// <param name="cancellationToken">Cancellation; it also ends the consumer.</param>
    /// <returns>A task completing when the acknowledgement was sent.</returns>
    /// <exception cref="ObjectDisposedException">The consumer was disposed or the call ended.</exception>
    Task AckAsync(ChangeBatch batch, CancellationToken cancellationToken = default);
}
