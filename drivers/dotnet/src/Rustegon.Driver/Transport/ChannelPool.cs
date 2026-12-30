// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Grpc.Core;
using Grpc.Core.Interceptors;
using Grpc.Net.Client;

namespace Rustegon.Driver.Internal.Transport;

/// <summary>
/// The client's gRPC channels: <see cref="RustegonClientSettings.ConnectionsPerEndpoint"/>
/// channels per endpoint, each over its own <see cref="SocketsHttpHandler"/> (dotnet-driver.md §3,
/// protocol.md §5.3: HTTP/2 keepalive 30 s / 10 s, several HTTP/2 connections when the server's
/// stream limit is reached). Calls pick a channel by power-of-two-choices on in-flight requests,
/// among the nodes retry.yaml R9 allows. The nodes are the endpoints of the settings plus those the
/// cluster announces (R10).
/// </summary>
/// <remarks>
/// Thread-safe. The slot array is replaced as a whole by <see cref="Announced"/>; each slot's in-flight counter is
/// changed only with <see cref="Interlocked"/> and read without a lock (a stale read merely makes
/// a slightly worse choice). A failed connection is retried by the channel itself
/// (exponential backoff from 1 s, capped at <see cref="MaxReconnectBackoff"/>); calls made
/// meanwhile fail fast as Unavailable.
/// </remarks>
internal sealed class ChannelPool : IDisposable
{
    /// <summary>HTTP/2 keepalive ping interval (protocol.md §5.3).</summary>
    internal static readonly TimeSpan KeepAliveInterval = TimeSpan.FromSeconds(30);

    /// <summary>Keepalive acknowledgement timeout (protocol.md §5.3).</summary>
    internal static readonly TimeSpan KeepAliveTimeout = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Cap of the channel's reconnect backoff after a connection failure (PD-119, TC-DRV-NET-029):
    /// gRPC's default cap is 120 s, so a node back after a long outage would stay unreachable for
    /// up to two minutes; 5 s matches the shortest endpoint ejection of dotnet-driver.md §3.
    /// </summary>
    internal static readonly TimeSpan MaxReconnectBackoff = TimeSpan.FromSeconds(5);

    /// <summary>Message size limit: documents are ≤ 16 MiB, bulk requests ≤ 48 MiB (protocol.md §5.4).</summary>
    private const int MaxMessageSize = 64 * 1024 * 1024;

    private readonly RustegonClientSettings _settings;
    private readonly TlsMaterial _tls;
    private readonly HttpMessageHandler? _handler;
    private readonly RustegonInterceptor _interceptor;
    private readonly int _seeds;
    private readonly Lock _gate = new();

    // Every node ever used, the seeds first; guarded by _gate. One that is no longer announced stays:
    // its transactions and cursors still need its channels.
    // shortcut: those channels close with the client; count their users if clusters ever change addresses often.
    private readonly List<Node> _known = [];

    // The channels of the current nodes.
    private Slot[] _slots;
    private bool _disposed;

    /// <param name="endpoints">The endpoints.</param>
    /// <param name="settings">The settings.</param>
    /// <param name="tls">The TLS material.</param>
    /// <param name="handler">Test hook: an in-process HTTP/2 handler (the fake gRPC server of
    /// retry.yaml, PD-073) used instead of sockets; null in production.</param>
    internal ChannelPool(IReadOnlyList<Endpoint> endpoints, RustegonClientSettings settings, TlsMaterial tls, HttpMessageHandler? handler = null)
    {
        _settings = settings;
        _tls = tls;
        _handler = handler;
        _interceptor = new RustegonInterceptor(settings.DefaultOperationTimeout);
        _seeds = endpoints.Count;
        foreach (Endpoint e in endpoints)
        {
            _known.Add(CreateNode(e));
        }

        _slots = [.. _known.SelectMany(n => n.Slots)];
    }

    private Node CreateNode(Endpoint endpoint)
    {
        var node = new Node(endpoint) { Slots = new Slot[_settings.ConnectionsPerEndpoint] };
        for (int i = 0; i < node.Slots.Length; i++)
        {
            GrpcChannel channel = _handler is null
                ? CreateChannel(endpoint, _settings, _tls)
                : GrpcChannel.ForAddress(new Uri($"http://{endpoint.Authority}"), new GrpcChannelOptions { HttpHandler = _handler, DisposeHttpClient = false });
            node.Slots[i] = new Slot(node, channel, channel.Intercept(_interceptor));
        }

        return node;
    }

    /// <summary>
    /// Makes the discovered nodes those of <paramref name="addresses"/> that are no seeds (R10); one
    /// already known keeps its channels. What is no address is skipped.
    /// </summary>
    internal void Announced(IEnumerable<string> addresses)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            List<Node> nodes = _known[.._seeds];
            foreach (string address in addresses)
            {
                try
                {
                    Endpoint e = Endpoint.Parse(ConnectionString.ParseHost(address));
                    bool Same(Node n) => string.Equals(n.Endpoint.Authority, e.Authority, StringComparison.OrdinalIgnoreCase);
                    if (nodes.Exists(Same))
                    {
                        continue;
                    }

                    Node? node = _known.Find(Same);
                    if (node is null)
                    {
                        node = CreateNode(e);
                        _known.Add(node);
                    }

                    nodes.Add(node);
                }
                catch (Exception e) when (e is ArgumentException or UriFormatException)
                {
                    // Not an address: the others are still good.
                }
            }

            Volatile.Write(ref _slots, [.. nodes.SelectMany(n => n.Slots)]);
        }
    }

    private static GrpcChannel CreateChannel(Endpoint endpoint, RustegonClientSettings settings, TlsMaterial tls)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = settings.ConnectTimeout,
            EnableMultipleHttp2Connections = true,
            KeepAlivePingDelay = KeepAliveInterval,
            KeepAlivePingTimeout = KeepAliveTimeout,
            KeepAlivePingPolicy = HttpKeepAlivePingPolicy.Always,
            PooledConnectionIdleTimeout = Timeout.InfiniteTimeSpan,
        };
        string authority = endpoint.Authority;
        if (settings.UseTls)
        {
            handler.SslOptions = tls.SslOptions(endpoint);
            if (tls.ServerName is not null)
            {
                // SocketsHttpHandler takes the TLS target name (SNI and certificate check) from the
                // request URI, not from SslOptions.TargetHost: address the channel by the expected
                // name and connect the socket to the real endpoint.
                authority = new Endpoint(tls.ServerName, endpoint.Port).Authority;
                var dialer = new Dialer(endpoint);
                handler.ConnectCallback = (_, ct) => dialer.ConnectAsync(ct);
            }
        }

        string scheme = settings.UseTls ? "https" : "http";
        return GrpcChannel.ForAddress(new Uri($"{scheme}://{authority}"), new GrpcChannelOptions
        {
            HttpHandler = handler,
            DisposeHttpClient = true,
            MaxReceiveMessageSize = MaxMessageSize,
            MaxSendMessageSize = MaxMessageSize,
            MaxReconnectBackoff = MaxReconnectBackoff,
        });
    }

    /// <summary>
    /// Opens the sockets of one channel whose TLS name is not its address. The calls waiting for a
    /// connection that fails learn it together (retry.yaml R9): the HTTP layer hands a failure to one
    /// call and dials again for the next, so with a node that is off each waited for the attempts of
    /// all those before it instead of going to another node. The channel's own dial does not do that.
    /// A refusal that comes at once is not kept: there is no queue behind it, and a node that just came
    /// back is found by the next attempt.
    /// </summary>
    private sealed class Dialer(Endpoint endpoint)
    {
        /// <summary>How long a failed attempt answers the ones after it: enough for the calls that
        /// waited for it, all of which come at once.</summary>
        private static readonly TimeSpan SharedFailure = TimeSpan.FromMilliseconds(100);

        // Stopwatch timestamp of the last failure to share; 0 for none.
        private long _failed;

        internal async ValueTask<Stream> ConnectAsync(CancellationToken cancellationToken)
        {
            long failed = Volatile.Read(ref _failed);
            if (failed != 0 && Stopwatch.GetElapsedTime(failed) < SharedFailure)
            {
                throw new SocketException((int)SocketError.TimedOut, "the connection attempt before this one failed");
            }

            long started = Stopwatch.GetTimestamp();

            // Ownership moves to the NetworkStream on success and is released in the catch otherwise.
#pragma warning disable CA2000
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
#pragma warning restore CA2000
            try
            {
                await socket.ConnectAsync(endpoint.Host, endpoint.Port, cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                if (Stopwatch.GetElapsedTime(started) >= SharedFailure)
                {
                    Volatile.Write(ref _failed, Stopwatch.GetTimestamp());
                }

                throw;
            }
        }
    }

    /// <summary>Picks a channel (power of two choices on in-flight calls) and counts the call in.</summary>
    /// <param name="only">The node that must serve the call, or null for any.</param>
    /// <param name="unreached">Nodes the operation could not reach.</param>
    /// <param name="avoid">The channel of a failed previous attempt: a retry goes to another one when
    /// there is one, so a channel still in its reconnect backoff (e.g. after a node restart, PD-119)
    /// does not fail the retry too.</param>
    /// <param name="otherNode">Prefer another node than the one of <paramref name="avoid"/>, not only another channel.</param>
    internal Lease Acquire(Node? only = null, List<Node>? unreached = null, Slot? avoid = null, bool otherNode = false)
    {
        long now = Environment.TickCount64;
        Slot[] slots = only?.Slots ?? Volatile.Read(ref _slots);
        if (unreached is { Count: > 0 })
        {
            slots = Prefer(slots, s => !unreached.Contains(s.Node));
        }

        // With every node ejected the choice is between all of them: one may be back.
        slots = Prefer(slots, s => !s.Node.IsEjected(now));
        if (avoid is not null)
        {
            if (otherNode)
            {
                slots = Prefer(slots, s => s.Node != avoid.Node);
            }

            slots = Prefer(slots, s => s != avoid);
        }

        Slot chosen = slots[0];
        if (slots.Length > 1)
        {
            Slot a = slots[RandomNumberGenerator.GetInt32(slots.Length)];
            Slot b = slots[RandomNumberGenerator.GetInt32(slots.Length)];
            chosen = Volatile.Read(ref b.InFlight) < Volatile.Read(ref a.InFlight) ? b : a;
        }

        Interlocked.Increment(ref chosen.InFlight);
        return new Lease(chosen);
    }

    /// <summary>The slots to keep, or all of them when none is (no copy when nothing is left out).</summary>
    private static Slot[] Prefer(Slot[] slots, Predicate<Slot> keep) =>
        Array.TrueForAll(slots, keep) || Array.FindAll(slots, keep) is not { Length: > 0 } kept ? slots : kept;

    /// <summary>Whether a node is left that is not in <paramref name="unreached"/>.</summary>
    internal bool HasOthers(List<Node> unreached) => Array.Exists(Volatile.Read(ref _slots), s => !unreached.Contains(s.Node));

    /// <summary>The current nodes, those of the settings first.</summary>
    internal IReadOnlyList<Node> Nodes => [.. Volatile.Read(ref _slots).Select(s => s.Node).Distinct()];

    /// <summary>Number of channels: <see cref="RustegonClientSettings.ConnectionsPerEndpoint"/> per node.</summary>
    internal int ChannelCount => Volatile.Read(ref _slots).Length;

    /// <summary>Calls currently counted in on any channel (a snapshot; 0 when the client is idle).</summary>
    internal int InFlight
    {
        get
        {
            int n = 0;
            foreach (Slot s in Volatile.Read(ref _slots))
            {
                n += Volatile.Read(ref s.InFlight);
            }

            return n;
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            foreach (Slot s in _known.SelectMany(n => n.Slots))
            {
                s.Channel.Dispose();
            }
        }
    }

    /// <summary>One channel and its in-flight counter.</summary>
    internal sealed class Slot
    {
        internal Slot(Node node, GrpcChannel channel, CallInvoker invoker)
        {
            Node = node;
            Channel = channel;
            Invoker = invoker;
        }

        internal Node Node { get; }

        internal GrpcChannel Channel { get; }

        internal CallInvoker Invoker { get; }

        // Only touched through Interlocked/Volatile (see the class remarks).
#pragma warning disable CA1051 // A ref-able field is needed for Interlocked.
        internal int InFlight;
#pragma warning restore CA1051
    }

    /// <summary>A channel in use by one call; disposing counts the call out.</summary>
    internal readonly struct Lease : IDisposable
    {
        private readonly Slot _slot;

        internal Lease(Slot slot)
        {
            _slot = slot;
        }

        internal CallInvoker Invoker => _slot.Invoker;

        internal Slot Slot => _slot;

        public void Dispose() => Interlocked.Decrement(ref _slot.InFlight);
    }
}
