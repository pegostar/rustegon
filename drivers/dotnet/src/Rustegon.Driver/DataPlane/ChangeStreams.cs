// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using Grpc.Core;
using Rustegon.Driver.Errors;
using Rustegon.Driver.Internal.Transport;
using V1 = Rustegon.V1;

namespace Rustegon.Driver.Internal.DataPlane;

/// <summary>Wire ↔ API conversions and the unary calls of <c>ChangeStreamService</c> (PD-356).</summary>
internal static class ChangeStreams
{
    private static V1.ChangeStreamService.ChangeStreamServiceClient Client(CallInvoker invoker) => new(invoker);

    internal static uint Millis(TimeSpan? duration, string name)
    {
        if (duration is not { } d)
        {
            return 0;
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(d, TimeSpan.Zero, name);
        return (uint)Math.Min(uint.MaxValue, d.TotalMilliseconds);
    }

    private static uint Count(int? value, string name)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(value ?? 0, name);
        return (uint)(value ?? 0);
    }

    internal static ByteString Token(ReadOnlyMemory<byte>? token) => ByteString.CopyFrom((token ?? default).Span);

    internal static ChangeEvent Event(V1.ChangeEvent e)
    {
        static RDocument? Doc(V1.Document? d) => d is null ? null : RDocReader.ReadDocument(d.Rdoc.Span);
        return new ChangeEvent(
            e.Op,
            e.Database,
            e.Collection,
            e.Key is null ? RDocValue.Null : RDocReader.ReadValue(e.Key.RdocValue.Span),
            new HlcTimestamp(e.CommitTs?.WallNs ?? 0, e.CommitTs?.Logical ?? 0),
            Doc(e.UpdateDescription?.Updated),
            e.UpdateDescription is { } u ? [.. u.Removed] : [],
            Doc(e.FullDocument),
            Doc(e.FullDocumentBeforeChange),
            e.Reason,
            e.ResumeToken.ToByteArray());
    }

    private static SubscriptionInfo Info(V1.SubscriptionInfo? i)
    {
        V1.SubscriptionSpec s = i?.Spec ?? new V1.SubscriptionSpec();
        static string? Text(string? t) => string.IsNullOrEmpty(t) ? null : t;
        return new SubscriptionInfo(
            s.Name,
            Text(s.Scope?.Database),
            Text(s.Scope?.Collection),
            Text(s.Filter),
            s.FullDocument,
            s.FullDocumentBeforeChange,
            s.Mode == V1.SubscriptionMode.Concurrent,
            (int)s.Partitions,
            TimeSpan.FromMilliseconds(s.AckTimeoutMs),
            (int)s.BatchMax,
            [.. (i?.Frontiers ?? []).Select(f => (ReadOnlyMemory<byte>)f.ToByteArray())],
            i?.CreatedAtMs ?? 0);
    }

    internal static async Task<SubscriptionInfo> CreateAsync(OperationExecutor executor, string name, SubscriptionOptions? options, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        var request = new V1.CreateSubscriptionRequest
        {
            Spec = new V1.SubscriptionSpec
            {
                Name = name,
                Scope = new V1.ChangeScope { Database = options?.Database ?? string.Empty, Collection = options?.Collection ?? string.Empty },
                Filter = options?.Filter ?? string.Empty,
                FullDocument = options?.FullDocument ?? false,
                FullDocumentBeforeChange = options?.FullDocumentBeforeChange ?? false,
                Mode = options?.ConcurrentPartitions is null ? V1.SubscriptionMode.Single : V1.SubscriptionMode.Concurrent,
                Partitions = Count(options?.ConcurrentPartitions, nameof(options)),
                AckTimeoutMs = Millis(options?.AckTimeout, nameof(options)),
                BatchMax = Count(options?.BatchMax, nameof(options)),
            },
            StartFrom = Token(options?.StartAfter),
        };

        // DDL: never retried alone (a lost reply would turn into RGN-1031).
        V1.CreateSubscriptionResponse r = await executor.UnaryAsync(
            (invoker, o) => Client(invoker).CreateSubscriptionAsync(request, o),
            new CallSpec(OperationKind.NoRetry),
            cancellationToken).ConfigureAwait(false);
        return Info(r.Subscription);
    }

    internal static async Task<bool> DeleteAsync(OperationExecutor executor, string name, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        V1.DeleteSubscriptionResponse r = await executor.UnaryAsync(
            (invoker, o) => Client(invoker).DeleteSubscriptionAsync(new V1.DeleteSubscriptionRequest { Name = name }, o),
            new CallSpec(OperationKind.NoRetry),
            cancellationToken).ConfigureAwait(false);
        return r.Deleted;
    }

    internal static async Task<IReadOnlyList<SubscriptionInfo>> ListAsync(OperationExecutor executor, CancellationToken cancellationToken)
    {
        V1.ListSubscriptionsResponse r = await executor.UnaryAsync(
            (invoker, o) => Client(invoker).ListSubscriptionsAsync(new V1.ListSubscriptionsRequest(), o),
            new CallSpec(OperationKind.Read),
            cancellationToken).ConfigureAwait(false);
        return [.. r.Subscriptions.Select(Info)];
    }

    /// <summary>Opens a change stream on a scope (empty collection: the database; both empty: the cluster).</summary>
    internal static async Task<IChangeStream> WatchAsync(OperationExecutor executor, string database, string collection, ChangeStreamOptions? options, CancellationToken cancellationToken)
    {
        byte[] token = options?.ResumeAfter?.ToArray() ?? [];
        var request = new V1.WatchRequest
        {
            Scope = new V1.ChangeScope { Database = database, Collection = collection },
            Filter = options?.Filter ?? string.Empty,
            FullDocument = options?.FullDocument ?? false,
            FullDocumentBeforeChange = options?.FullDocumentBeforeChange ?? false,
            ResumeToken = ByteString.CopyFrom(token),
            ResolvedIntervalMs = Millis(options?.ResolvedInterval, nameof(options)),
        };
        AsyncServerStreamingCall<V1.WatchResponse>? call = null;

        // Opening is idempotent (nothing was delivered yet), so it is retried like a read.
        await executor.OpenStreamAsync(
            (invoker, o) =>
            {
                AsyncServerStreamingCall<V1.WatchResponse> c = call = Client(invoker).Watch(request, o);
                return new StreamOpen(c, c.ResponseHeadersAsync, () => c.ResponseStream.MoveNext(CancellationToken.None));
            },
            new CallSpec(OperationKind.Read),
            cancellationToken).ConfigureAwait(false);
        return new ChangeStream(call!, token);
    }

    /// <summary>Attaches a worker to a subscription.</summary>
    internal static async Task<ISubscriptionConsumer> ConsumeAsync(OperationExecutor executor, string name, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        AsyncDuplexStreamingCall<V1.ConsumeRequest, V1.ConsumeResponse>? call = null;

        // Never retried alone: each attempt attaches a worker.
        await executor.OpenStreamAsync(
            (invoker, o) =>
            {
                AsyncDuplexStreamingCall<V1.ConsumeRequest, V1.ConsumeResponse> c = Client(invoker).Consume(o);
                call = c;
                return new StreamOpen(c, StartAsync(c, name), () => c.ResponseStream.MoveNext(CancellationToken.None));
            },
            new CallSpec(OperationKind.NoRetry),
            cancellationToken).ConfigureAwait(false);
        return new SubscriptionConsumer(call!);
    }

    private static async Task<Metadata> StartAsync(AsyncDuplexStreamingCall<V1.ConsumeRequest, V1.ConsumeResponse> call, string name)
    {
        try
        {
            await call.RequestStream.WriteAsync(new V1.ConsumeRequest { Start = new V1.ConsumeStart { Name = name } }).ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            // The call already ended: its status, read by the executor, is the real error.
        }

        return await call.ResponseHeadersAsync.ConfigureAwait(false);
    }

    /// <summary>The exception of a failed read or write of a stream.</summary>
    internal static Exception Failure(RpcException e, bool closed, object owner, CancellationToken cancellationToken)
    {
        if (e.StatusCode == StatusCode.Cancelled && cancellationToken.IsCancellationRequested)
        {
            return new OperationCanceledException("The operation was cancelled.", e, cancellationToken);
        }

        // Disposed while waiting: the cancellation is the caller's own close, not a server error.
        return closed ? new ObjectDisposedException(owner.GetType().FullName) : ErrorMapper.FromRpcException(e);
    }
}

/// <summary>The change stream (see <see cref="IChangeStream"/>).</summary>
internal sealed class ChangeStream : IChangeStream
{
    private readonly AsyncServerStreamingCall<V1.WatchResponse> _call;

    // Replaced, never mutated: ResumeToken may be read while NextAsync runs.
    private volatile byte[] _token;
    private int _closed;

    internal ChangeStream(AsyncServerStreamingCall<V1.WatchResponse> call, byte[] token)
    {
        _call = call;
        _token = token;
    }

    public ReadOnlyMemory<byte> ResumeToken => _token;

    public async Task<ChangeEvent?> NextAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
        try
        {
            while (await _call.ResponseStream.MoveNext(cancellationToken).ConfigureAwait(false))
            {
                V1.WatchResponse r = _call.ResponseStream.Current;
                if (r.ItemCase == V1.WatchResponse.ItemOneofCase.Event)
                {
                    _token = r.Event.ResumeToken.ToByteArray();
                    return ChangeStreams.Event(r.Event);
                }

                // Checkpoints are not surfaced: they only advance the resume token.
                if (r.ItemCase == V1.WatchResponse.ItemOneofCase.Resolved)
                {
                    _token = r.Resolved.ResumeToken.ToByteArray();
                }
            }

            return null;
        }
        catch (RpcException e)
        {
            throw ChangeStreams.Failure(e, Volatile.Read(ref _closed) != 0, this, cancellationToken);
        }
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            _call.Dispose();
        }

        return ValueTask.CompletedTask;
    }
}

/// <summary>The subscription consumer (see <see cref="ISubscriptionConsumer"/>).</summary>
internal sealed class SubscriptionConsumer : ISubscriptionConsumer
{
    /// <summary>Longest wait of <see cref="DisposeAsync"/> for the server to end the call.</summary>
    private static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(5);

    private readonly AsyncDuplexStreamingCall<V1.ConsumeRequest, V1.ConsumeResponse> _call;
    private int _closed;

    internal SubscriptionConsumer(AsyncDuplexStreamingCall<V1.ConsumeRequest, V1.ConsumeResponse> call)
    {
        _call = call;
    }

    private bool Closed => Volatile.Read(ref _closed) != 0;

    public async Task<ChangeBatch?> NextAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Closed, this);
        try
        {
            if (!await _call.ResponseStream.MoveNext(cancellationToken).ConfigureAwait(false))
            {
                return null;
            }

            V1.ConsumeResponse r = _call.ResponseStream.Current;
            return new ChangeBatch(r.BatchId, [.. r.Events.Select(ChangeStreams.Event)]);
        }
        catch (RpcException e)
        {
            throw ChangeStreams.Failure(e, Closed, this, cancellationToken);
        }
    }

    public async Task AckAsync(ChangeBatch batch, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(batch);
        ObjectDisposedException.ThrowIf(Closed, this);
        try
        {
            await _call.RequestStream.WriteAsync(new V1.ConsumeRequest { Ack = new V1.ConsumeAck { BatchId = batch.Id } }, cancellationToken).ConfigureAwait(false);
        }
        catch (RpcException e)
        {
            throw ChangeStreams.Failure(e, Closed, this, cancellationToken);
        }
        catch (InvalidOperationException e)
        {
            // The call ended: nothing can be acknowledged on it any more.
            throw new ObjectDisposedException(GetType().FullName, e);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }

        try
        {
            // Half-close and wait for the server's end of the call, so the acknowledgements sent
            // before are applied; a batch arriving meanwhile is dropped (it stays unacknowledged).
            using var limit = new CancellationTokenSource(CloseTimeout);
            await _call.RequestStream.CompleteAsync().WaitAsync(limit.Token).ConfigureAwait(false);
            while (await _call.ResponseStream.MoveNext(limit.Token).ConfigureAwait(false))
            {
            }
        }
        catch (Exception e) when (e is RpcException or OperationCanceledException or InvalidOperationException)
        {
            // Best effort: the call is released below whatever its state.
        }
        finally
        {
            _call.Dispose();
        }
    }
}
