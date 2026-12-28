// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

using System;
using System.Threading;

namespace Rustegon.Driver.Internal.Transport;

/// <summary>
/// One node of the cluster: its channels, and whether it is left aside because it cannot be reached
/// (retry.yaml R9). Times are <see cref="Environment.TickCount64"/> milliseconds.
/// </summary>
/// <remarks>Thread-safe: <see cref="_gate"/> protects the writes; the checks of every call read without it.</remarks>
internal sealed class Node
{
    /// <summary>First wait of a node that cannot be reached; doubled at each failure in a row.</summary>
    internal static readonly TimeSpan EjectBase = TimeSpan.FromSeconds(5);

    /// <summary>Longest wait.</summary>
    internal static readonly TimeSpan EjectCap = TimeSpan.FromSeconds(60);

    private readonly Lock _gate = new();
    private int _failures;
    private long _ejectedUntil;

    internal Node(Endpoint endpoint)
    {
        Endpoint = endpoint;
    }

    internal Endpoint Endpoint { get; }

    /// <summary>The node's channels (set once by the pool that creates the node).</summary>
    internal ChannelPool.Slot[] Slots { get; init; } = [];

    internal bool IsEjected(long now) => now < Volatile.Read(ref _ejectedUntil);

    /// <summary>Leaves the node aside.</summary>
    internal void Eject(long now)
    {
        lock (_gate)
        {
            // The calls in flight when a node dies fail together: they count as one failure.
            if (now < _ejectedUntil)
            {
                return;
            }

            double wait = Math.Min(EjectCap.TotalMilliseconds, EjectBase.TotalMilliseconds * Math.Pow(2, _failures));
            _failures++;
            Volatile.Write(ref _ejectedUntil, now + (long)wait);
        }
    }

    /// <summary>The node answered: it is a candidate again and its next failure is a first one.</summary>
    internal void Reached()
    {
        if (Volatile.Read(ref _failures) == 0)
        {
            return;
        }

        lock (_gate)
        {
            _failures = 0;
            Volatile.Write(ref _ejectedUntil, 0);
        }
    }
}
