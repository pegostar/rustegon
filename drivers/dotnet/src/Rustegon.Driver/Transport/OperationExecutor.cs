// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Grpc.Core;
using Rustegon.Driver.Errors;
using Rustegon.Driver.Internal.Auth;
using V1 = Rustegon.V1;

namespace Rustegon.Driver.Internal.Transport;

/// <summary>How the retry policy treats an operation (retry.yaml R2).</summary>
internal enum OperationKind
{
    /// <summary>A read: retried when <see cref="RustegonClientSettings.RetryReads"/>.</summary>
    Read,

    /// <summary>A write outside a transaction: retried when <see cref="RustegonClientSettings.RetryWrites"/>, with the same request id.</summary>
    Write,

    /// <summary>Never retried alone: operations inside a transaction, transaction control (begin/commit/rollback/status/heartbeat), DDL (create/drop), GetMore, KillCursor (R2, R3, PD-097).</summary>
    NoRetry,
}

/// <summary>What the executor needs to know about one operation.</summary>
/// <param name="Kind">Retry class.</param>
/// <param name="Timeout">Deadline of the whole operation (all attempts); null = the client default.</param>
/// <param name="Session">Session whose causality token is sent and updated, or null.</param>
/// <param name="Only">The node that holds the operation's transaction or cursor: no other can serve it (R9).</param>
/// <param name="First">The node that knows most about it: any other when that one cannot be reached (R9).</param>
internal readonly record struct CallSpec(OperationKind Kind, TimeSpan? Timeout = null, ClientSession? Session = null, Node? Only = null, Node? First = null);

/// <summary>A long-lived streaming call being opened by <see cref="OperationExecutor.OpenStreamAsync"/>.</summary>
/// <param name="Call">The call (disposed by the executor when the open fails).</param>
/// <param name="Accepted">Completes when the server answered the call (response headers).</param>
/// <param name="Read">Reads the response stream once (<c>MoveNext</c>): on a refused call it throws the call's status.</param>
internal sealed record StreamOpen(IDisposable Call, Task<Metadata> Accepted, Func<Task<bool>> Read);

/// <summary>
/// Runs one operation: picks a channel, attaches request id, authorization, causality token and
/// deadline, maps failures to the exception hierarchy, and applies the retry policy of
/// dotnet-driver.md §8 as pinned by <c>drivers/conformance/retry.yaml</c>:
/// <list type="bullet">
/// <item>R1: retried only when the failure's <c>ErrorDetail.retryable</c> (or its transport
/// fallback) says so, at most <see cref="RustegonClientSettings.MaxRetries"/> times, full-jitter
/// backoff base 10 ms ×2 capped at 1 s; RateLimited waits at least <c>retry_after_ms</c>;</item>
/// <item>R2: reads need <c>RetryReads</c>; writes need <c>RetryWrites</c> and resend the same
/// <c>rgn-request-id</c> (the server deduplicates, protocol.md §5.1); nothing inside a transaction
/// is retried alone;</item>
/// <item>R4: the deadline belongs to the operation, not to an attempt; once it has passed (or a
/// backoff would pass it) nothing is retried;</item>
/// <item>R5: RGN-4005 on a session credential re-authenticates once and resends once, outside the
/// retry budget; a second RGN-4005 is surfaced;</item>
/// <item>R9: a node that cannot be reached is left aside and the call goes on elsewhere; a retry
/// prefers another node, except of a write that may have been applied, which stays on its own;</item>
/// <item>R10: after a successful call, at most once a minute, the nodes the cluster announces are added.</item>
/// </list>
/// R3 (no retry of GetMore / of a stream that delivered data) is the callers' choice of
/// <see cref="OperationKind.NoRetry"/> and of <see cref="ServerStreamAsync"/>.
/// </summary>
internal sealed class OperationExecutor
{
    /// <summary>Backoff base (retry.yaml <c>defaults.backoff</c>, transactions.md §5).</summary>
    internal static readonly TimeSpan BackoffBase = TimeSpan.FromMilliseconds(10);

    /// <summary>Backoff cap.</summary>
    internal static readonly TimeSpan BackoffCap = TimeSpan.FromSeconds(1);

    /// <summary>How often the nodes of the cluster are asked for (R10).</summary>
    private static readonly TimeSpan DiscoveryPeriod = TimeSpan.FromSeconds(60);

    /// <summary>How long a call waits for that answer (R10).</summary>
    private static readonly TimeSpan DiscoveryTimeout = TimeSpan.FromSeconds(5);

    /// <summary>The header carrying <c>google.rpc.Status</c> with the server's <c>ErrorDetail</c> (protocol.md §7).</summary>
    private const string StatusDetailsHeader = "grpc-status-details-bin";

    private readonly ChannelPool _pool;
    private readonly SessionAuthenticator _auth;
    private readonly RustegonClientSettings _settings;
    private int _closed;

    // Environment.TickCount64 from which the next discovery is due.
    private long _discoveryDue;

    internal OperationExecutor(ChannelPool pool, SessionAuthenticator auth, RustegonClientSettings settings)
    {
        _pool = pool;
        _auth = auth;
        _settings = settings;
    }

    /// <summary>The client settings (read-only use).</summary>
    internal RustegonClientSettings Settings => _settings;

    /// <summary>The channel pool (driver internal; the stress tests read its counters).</summary>
    internal ChannelPool Pool => _pool;

    /// <summary>Marks the client closed: later operations fail with <see cref="ObjectDisposedException"/> before any I/O.</summary>
    internal void Close() => Volatile.Write(ref _closed, 1);

    internal void ThrowIfClosed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, typeof(RustegonClient));

    /// <summary>Full-jitter backoff of the <paramref name="attempt"/>-th retry (1-based): uniform in [0, min(cap, base·2^(attempt−1))].</summary>
    internal static TimeSpan Backoff(int attempt)
    {
        double ceiling = Math.Min(BackoffCap.TotalMilliseconds, BackoffBase.TotalMilliseconds * Math.Pow(2, Math.Max(0, attempt - 1)));
        return TimeSpan.FromMilliseconds(RandomNumberGenerator.GetInt32((int)ceiling + 1));
    }

    /// <summary>
    /// Waits at least <paramref name="delay"/>: timer-based delays may fire up to a clock tick
    /// early, and RateLimited must wait at least <c>retry_after_ms</c> (retry.yaml R1).
    /// </summary>
    internal static async Task DelayAtLeastAsync(TimeSpan delay, CancellationToken cancellationToken)
    {
        long start = Stopwatch.GetTimestamp();
        TimeSpan left = delay;
        while (left > TimeSpan.Zero)
        {
            await Task.Delay(left, cancellationToken).ConfigureAwait(false);
            left = delay - Stopwatch.GetElapsedTime(start);
        }
    }

    /// <summary>Logs in now, on the first node that can be reached.</summary>
    internal Task LoginAsync(CancellationToken cancellationToken) =>
        // An attempt authenticates before its call; here there is nothing to call.
        UnaryAsync(
            (_, _) => new AsyncUnaryCall<bool>(Task.FromResult(true), Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => [], () => { }),
            new CallSpec(OperationKind.NoRetry),
            cancellationToken);

    /// <summary>
    /// Asks a node for the addresses the cluster announces, when it is time to (R10). It never
    /// fails the call it follows. Not a background task: the client would need one that outlives
    /// its calls, for one short call a minute.
    /// </summary>
    private async Task DiscoverAsync(CancellationToken cancellationToken)
    {
        // Who moves the due time does the discovery: the others, its own call included, go on.
        long now = Environment.TickCount64;
        long due = Volatile.Read(ref _discoveryDue);
        if (!_settings.DiscoverTopology || now < due
            || Interlocked.CompareExchange(ref _discoveryDue, now + (long)DiscoveryPeriod.TotalMilliseconds, due) != due)
        {
            return;
        }

        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(DiscoveryTimeout);
            V1.GetServerInfoResponse info = await UnaryAsync(
                (invoker, o) => new V1.SessionService.SessionServiceClient(invoker).GetServerInfoAsync(new V1.GetServerInfoRequest(), o),
                new CallSpec(OperationKind.NoRetry),
                limit.Token).ConfigureAwait(false);
            if (info.NodeAddresses.Count > 0)
            {
                _pool.Announced(info.NodeAddresses);
            }
        }
#pragma warning disable CA1031 // The caller's operation succeeded: whatever goes wrong here is not its failure.
        catch (Exception)
#pragma warning restore CA1031
        {
            // The nodes already known stay in use.
        }
    }

    /// <summary>Runs a unary call with the retry policy (Ping, GetServerInfo and older call sites: reads).</summary>
    internal Task<TResponse> UnaryAsync<TResponse>(
        Func<CallInvoker, CallOptions, AsyncUnaryCall<TResponse>> call,
        CancellationToken cancellationToken) => UnaryAsync(call, new CallSpec(OperationKind.Read), cancellationToken);

    /// <summary>Runs a unary call with the retry policy.</summary>
    /// <param name="call">Starts the call on an invoker with the given options.</param>
    /// <param name="spec">Retry class, timeout and session.</param>
    /// <param name="cancellationToken">Caller cancellation.</param>
    internal async Task<TResponse> UnaryAsync<TResponse>(
        Func<CallInvoker, CallOptions, AsyncUnaryCall<TResponse>> call,
        CallSpec spec,
        CancellationToken cancellationToken) => (await UnaryLocatedAsync(call, spec, cancellationToken).ConfigureAwait(false)).Response;

    /// <summary>
    /// <see cref="UnaryAsync{TResponse}(Func{CallInvoker, CallOptions, AsyncUnaryCall{TResponse}}, CallSpec, CancellationToken)"/>,
    /// also returning the node that answered: what the call opened lives there (R9).
    /// </summary>
    internal async Task<(TResponse Response, Node Node)> UnaryLocatedAsync<TResponse>(
        Func<CallInvoker, CallOptions, AsyncUnaryCall<TResponse>> call,
        CallSpec spec,
        CancellationToken cancellationToken)
    {
        ThrowIfClosed();
        var attempt = new Attempts(this, spec);
        while (true)
        {
            ChannelPool.Lease lease = attempt.Acquire();
            string? authorization = null;
            RustegonException failure;
            try
            {
                authorization = await _auth.GetAuthorizationAsync(lease.Slot, cancellationToken).ConfigureAwait(false);
                using AsyncUnaryCall<TResponse> pending = call(lease.Invoker, attempt.Options(authorization, cancellationToken));
                TResponse response = await pending.ResponseAsync.ConfigureAwait(false);
                spec.Session?.Observe(pending.GetTrailers());
                Node node = attempt.Succeeded();
                await DiscoverAsync(cancellationToken).ConfigureAwait(false);
                return (response, node);
            }
            catch (RpcException e) when (e.StatusCode == StatusCode.Cancelled && cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException("The operation was cancelled.", e, cancellationToken);
            }
            catch (RpcException e)
            {
                failure = ErrorMapper.FromRpcException(e);
            }
            catch (RustegonException e)
            {
                // A failed login (mapped by the authenticator) follows the same policy.
                failure = e;
            }
            finally
            {
                lease.Dispose();
            }

            if (await attempt.RetryAsync(failure, authorization, cancellationToken).ConfigureAwait(false) is { } error)
            {
                throw error;
            }
        }
    }

    /// <summary>
    /// Runs a server-streaming call and reads every message. A failure before the first message
    /// follows the retry policy; once a message has arrived the stream is never retried (R3), so
    /// no row can be delivered twice. Also returns the node that answered, which holds the cursor.
    /// </summary>
    internal async Task<(List<TResponse> Messages, Node Node)> ServerStreamAsync<TResponse>(
        Func<CallInvoker, CallOptions, AsyncServerStreamingCall<TResponse>> call,
        CallSpec spec,
        CancellationToken cancellationToken)
    {
        ThrowIfClosed();
        var attempt = new Attempts(this, spec);
        while (true)
        {
            ChannelPool.Lease lease = attempt.Acquire();
            string? authorization = null;
            var messages = new List<TResponse>();
            RustegonException failure;
            try
            {
                authorization = await _auth.GetAuthorizationAsync(lease.Slot, cancellationToken).ConfigureAwait(false);
                using AsyncServerStreamingCall<TResponse> pending = call(lease.Invoker, attempt.Options(authorization, cancellationToken));
                while (await pending.ResponseStream.MoveNext(cancellationToken).ConfigureAwait(false))
                {
                    messages.Add(pending.ResponseStream.Current);
                }

                spec.Session?.Observe(pending.GetTrailers());
                Node node = attempt.Succeeded();
                await DiscoverAsync(cancellationToken).ConfigureAwait(false);
                return (messages, node);
            }
            catch (RpcException e) when (e.StatusCode == StatusCode.Cancelled && cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException("The operation was cancelled.", e, cancellationToken);
            }
            catch (RpcException e)
            {
                failure = ErrorMapper.FromRpcException(e);
            }
            catch (RustegonException e)
            {
                failure = e;
            }
            finally
            {
                lease.Dispose();
            }

            if (messages.Count > 0)
            {
                throw failure;
            }

            if (await attempt.RetryAsync(failure, authorization, cancellationToken).ConfigureAwait(false) is { } error)
            {
                throw error;
            }
        }
    }

    /// <summary>
    /// Runs a client-streaming call once: never retried, whatever <paramref name="spec"/> says,
    /// because the input has been consumed (FR-BLK-002). Only a node that cannot be reached is
    /// left for another one: <paramref name="write"/>, which sends the messages, then failed at its
    /// first <c>WriteAsync</c>, so it must consume no input before it. The stream is then completed
    /// and the response awaited. If writing fails (a local error or a server that already failed the
    /// call), the call is cancelled on dispose and the server's status, when it has one, wins over
    /// the local write error.
    /// </summary>
    internal async Task<TResponse> ClientStreamAsync<TRequest, TResponse>(
        Func<CallInvoker, CallOptions, AsyncClientStreamingCall<TRequest, TResponse>> call,
        Func<IClientStreamWriter<TRequest>, Task> write,
        CallSpec spec,
        CancellationToken cancellationToken)
    {
        ThrowIfClosed();
        var attempt = new Attempts(this, spec with { Kind = OperationKind.NoRetry }, reauthenticate: false);
        while (true)
        {
            ChannelPool.Lease lease = attempt.Acquire();
            RustegonException failure;
            try
            {
                string? authorization = await _auth.GetAuthorizationAsync(lease.Slot, cancellationToken).ConfigureAwait(false);
                using AsyncClientStreamingCall<TRequest, TResponse> pending = call(lease.Invoker, attempt.Options(authorization, cancellationToken));
                try
                {
                    await write(pending.RequestStream).ConfigureAwait(false);
                }
                catch (Exception e) when (e is RpcException or InvalidOperationException)
                {
                    // The server ended the call while we were writing: its status is the real error.
                    await pending.ResponseAsync.ConfigureAwait(false);
                    throw;
                }

                await pending.RequestStream.CompleteAsync().ConfigureAwait(false);
                TResponse response = await pending.ResponseAsync.ConfigureAwait(false);
                spec.Session?.Observe(pending.GetTrailers());
                attempt.Succeeded();
                await DiscoverAsync(cancellationToken).ConfigureAwait(false);
                return response;
            }
            catch (RpcException e) when (e.StatusCode == StatusCode.Cancelled && cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException("The operation was cancelled.", e, cancellationToken);
            }
            catch (RpcException e)
            {
                failure = ErrorMapper.FromRpcException(e);
            }
            catch (RustegonException e)
            {
                failure = e;
            }
            finally
            {
                lease.Dispose();
            }

            if (await attempt.RetryAsync(failure, null, cancellationToken).ConfigureAwait(false) is { } error)
            {
                throw error;
            }
        }
    }

    /// <summary>
    /// Opens a long-lived streaming call (a change stream, a subscription consumer; PD-356) and
    /// returns once the server accepted it, so an error of the open surfaces here and what is
    /// committed afterwards is delivered. The open follows the retry policy of
    /// <paramref name="spec"/>; the call carries the usual headers and no deadline, and it is
    /// not bound to <paramref name="cancellationToken"/>, which only cancels the open.
    /// </summary>
    /// <param name="start">Starts the call; the caller keeps the typed call of the last invocation.</param>
    /// <param name="spec">Retry class of the open.</param>
    /// <param name="cancellationToken">Cancels the open.</param>
    internal async Task OpenStreamAsync(Func<CallInvoker, CallOptions, StreamOpen> start, CallSpec spec, CancellationToken cancellationToken)
    {
        ThrowIfClosed();
        var attempt = new Attempts(this, spec);
        while (true)
        {
            ChannelPool.Lease lease = attempt.Acquire();
            string? authorization = null;
            StreamOpen? open = null;
            RustegonException failure;
            try
            {
                authorization = await _auth.GetAuthorizationAsync(lease.Slot, cancellationToken).ConfigureAwait(false);
                open = start(lease.Invoker, attempt.Options(authorization, CancellationToken.None, deadline: false));
                Metadata headers = await open.Accepted.WaitAsync(cancellationToken).ConfigureAwait(false);

                // A refused call is a trailers-only response: the server's error detail is then
                // among the response headers and the stream has no message, so reading it throws
                // the status at once. An accepted call has no detail there and is not read here.
                // shortcut: a refusal without ErrorDetail (not from a Rustegon server) surfaces
                // at the first read instead; upgrade if Grpc.Net exposes the call's end at headers.
                if (headers.Get(StatusDetailsHeader) is not null)
                {
                    await open.Read().WaitAsync(cancellationToken).ConfigureAwait(false);
                }

                attempt.Succeeded();
                await DiscoverAsync(cancellationToken).ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException)
            {
                open?.Call.Dispose();
                throw;
            }
            catch (RpcException e)
            {
                failure = ErrorMapper.FromRpcException(e);
            }
            catch (RustegonException e)
            {
                failure = e;
            }
            finally
            {
                lease.Dispose();
            }

            open?.Call.Dispose();
            if (await attempt.RetryAsync(failure, authorization, cancellationToken).ConfigureAwait(false) is { } error)
            {
                throw error;
            }
        }
    }

    /// <summary>A channel for calls that manage their own lifecycle (logout on dispose).</summary>
    internal CallInvoker AnyInvoker()
    {
        using ChannelPool.Lease lease = _pool.Acquire();
        return lease.Invoker;
    }

    /// <summary>The proto read consistency of an operation (null = server default; never inside a transaction).</summary>
    internal V1.ReadConsistency? Consistency(ReadConsistency? level, TimeSpan? maxStaleness, string? sessionToken = null)
    {
        ReadConsistency? effective = level ?? _settings.ReadConsistency;
        if (effective is null)
        {
            return null;
        }

        TimeSpan? staleness = maxStaleness ?? _settings.MaxStaleness;
        if (effective == ReadConsistency.BoundedStaleness && staleness is null)
        {
            throw new ArgumentException("ReadConsistency.BoundedStaleness needs MaxStaleness.");
        }

        if (staleness <= TimeSpan.Zero)
        {
            throw new ArgumentException("MaxStaleness must be positive.");
        }

        V1.ReadConsistencyLevel proto = LevelOf(effective.Value);
        var c = new V1.ReadConsistency { Level = proto };
        bool bounded = proto is V1.ReadConsistencyLevel.BoundedStaleness or V1.ReadConsistencyLevel.Follower;
        if (bounded && staleness is { } s)
        {
            c.MaxStalenessMs = (uint)Math.Min(uint.MaxValue, Math.Ceiling(s.TotalMilliseconds));
        }

        if (proto == V1.ReadConsistencyLevel.Snapshot && sessionToken is not null)
        {
            c.At = sessionToken;
        }

        return c;
    }

    /// <summary>The proto level of a read consistency; the aliases are read levels of §2 (consistency.md §4).</summary>
    internal static V1.ReadConsistencyLevel LevelOf(ReadConsistency level) => level switch
    {
        ReadConsistency.BoundedStaleness => V1.ReadConsistencyLevel.BoundedStaleness,
        ReadConsistency.Follower or ReadConsistency.One or ReadConsistency.LocalOne => V1.ReadConsistencyLevel.Follower,
        ReadConsistency.Session => V1.ReadConsistencyLevel.Session,
        ReadConsistency.Snapshot => V1.ReadConsistencyLevel.Snapshot,
        _ => V1.ReadConsistencyLevel.Linearizable,
    };

    /// <summary>The write concern a client-wide alias selects (consistency.md §4): <c>All</c> for <c>EachQuorum</c>/<c>All</c>.</summary>
    internal static WriteConcern? AliasConcern(ReadConsistency? level) =>
        level is ReadConsistency.EachQuorum or ReadConsistency.All ? WriteConcern.All : null;

    /// <summary>The proto write concern of an operation (unspecified = server default).</summary>
    internal V1.WriteConcern Concern(WriteConcern? concern) => (concern ?? _settings.WriteConcern ?? AliasConcern(_settings.ReadConsistency)) switch
    {
        null => V1.WriteConcern.Unspecified,
        WriteConcern.Majority => V1.WriteConcern.Majority,
        WriteConcern.All => V1.WriteConcern.All,
        WriteConcern.LocalDcMajority => V1.WriteConcern.LocalDcMajority,
        WriteConcern.SyncCrossDc => V1.WriteConcern.SyncCrossDc,
        _ => V1.WriteConcern.AsyncCrossDc,
    };

    /// <summary>Per-operation state of the retry loop.</summary>
    private sealed class Attempts
    {
        private readonly OperationExecutor _executor;
        private readonly CallSpec _spec;

        // One id for every attempt: a retry after a lost response is deduplicated by the server
        // (protocol.md §5.1) instead of executing twice.
        private readonly string _requestId = RustegonInterceptor.NewRequestId();
        private readonly DateTime _deadline;

        // Nodes this operation could not reach.
        private readonly List<Node> _unreached = [];
        private int _retries;
        private bool _reauthenticated;

        // The node the next attempt must go to (R9).
        private Node? _only;

        // The channel of the last attempt, and whether the next one prefers another node.
        private ChannelPool.Slot? _last;
        private bool _otherNode;

        // The request itself left (as far as this driver knows): false while the login before it runs.
        private bool _sent;

        // The first failure of a write that may have been applied: only its node can tell (R9).
        private RustegonException? _unknown;

        /// <param name="executor">The executor.</param>
        /// <param name="spec">The operation.</param>
        /// <param name="reauthenticate">false: RGN-4005 is surfaced, the call cannot be resent.</param>
        internal Attempts(OperationExecutor executor, CallSpec spec, bool reauthenticate = true)
        {
            _executor = executor;
            _spec = spec;
            _only = spec.Only ?? spec.First;
            _reauthenticated = !reauthenticate;
            _deadline = DateTime.UtcNow + (spec.Timeout ?? executor._settings.DefaultOperationTimeout);
        }

        /// <summary>A channel for the next attempt.</summary>
        internal ChannelPool.Lease Acquire()
        {
            _sent = false;
            ChannelPool.Lease lease = _executor._pool.Acquire(_only, _unreached, _last, _otherNode);
            _last = lease.Slot;
            return lease;
        }

        /// <summary>Notes that the node of the attempt answered, and returns it.</summary>
        internal Node Succeeded()
        {
            Node node = _last!.Node;
            node.Reached();
            return node;
        }

        // deadline false = a long-lived stream: DateTime.MaxValue means no deadline to gRPC and
        // keeps the interceptor from adding the default one.
        internal CallOptions Options(string? authorization, CancellationToken cancellationToken, bool deadline = true)
        {
            _sent = true;
            var headers = new Metadata { { RustegonInterceptor.RequestIdHeader, _requestId } };
            if (authorization is not null)
            {
                headers.Add("authorization", authorization);
            }

            if (_spec.Session?.TokenToSend is { } token)
            {
                headers.Add(ClientSession.CausalityTokenHeader, token);
            }

            return new CallOptions(headers, deadline ? _deadline : DateTime.MaxValue, cancellationToken);
        }

        /// <summary>null to resend now (after the backoff wait), else the error to surface.</summary>
        internal async Task<RustegonException?> RetryAsync(RustegonException failure, string? authorization, CancellationToken cancellationToken)
        {
            Node node = _last!.Node;
            bool unreached = ErrorMapper.NeverConnected(failure);
            if (unreached)
            {
                node.Eject(Environment.TickCount64);
                if (_unknown is not null)
                {
                    // The only node that knew whether the write was applied is gone.
                    return _unknown;
                }

                _unreached.Add(node);
                if (_spec.Only is null && _executor._pool.HasOthers(_unreached) && DateTime.UtcNow < _deadline)
                {
                    // Nothing was sent: not a retry, whatever the operation.
                    _only = null;
                    return null;
                }

                _unreached.Clear();
            }
            else if (failure.Code == ErrorCodes.NodeDraining)
            {
                node.Eject(Environment.TickCount64);
            }
            else if (_sent)
            {
                node.Reached();
            }

            if (failure.Code == ErrorCodes.SessionExpired)
            {
                // R5: an expired session is cured by a new login, once, outside the budget.
                if (_reauthenticated || !_executor._auth.UsesSessions)
                {
                    return failure;
                }

                _reauthenticated = true;
                _executor._auth.Invalidate(authorization);
                return null;
            }

            RustegonClientSettings s = _executor._settings;
            bool allowed = _spec.Kind switch
            {
                OperationKind.Read => s.RetryReads,
                OperationKind.Write => s.RetryWrites,
                _ => false,
            };
            if (!failure.IsRetryable || !allowed || _retries >= s.MaxRetries)
            {
                return failure;
            }

            _retries++;
            TimeSpan delay = Backoff(_retries);
            if (failure is RateLimitedException { RetryAfter: { } after } && after > delay)
            {
                delay = after;
            }

            if (DateTime.UtcNow + delay >= _deadline)
            {
                return failure;
            }

            if (_spec.Kind == OperationKind.Write && _sent && !unreached && ErrorMapper.MayHaveBeenApplied(failure))
            {
                // Only this node remembers the request id: another one would apply the write again.
                _only = node;
                _unknown ??= failure;
            }

            _otherNode = _only is null;
            await DelayAtLeastAsync(delay, cancellationToken).ConfigureAwait(false);
            return null;
        }
    }
}
