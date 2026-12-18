// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

using System;
using System.Threading;
using System.Threading.Tasks;
using Grpc.Core;

namespace Rustegon.Driver.Internal;

/// <summary>
/// The R1 session (PD-069): remembers the largest <c>rgn-causality-token</c> trailer seen and sends
/// it on later operations of the session (protocol.md §2). Tokens are <c>1.&lt;wall_ns&gt;.&lt;logical&gt;</c>
/// and compare by (wall, logical): with concurrent operations an older answer arriving last must
/// not move the session back (PD-768). Thread-safe: compare-and-swap on a single reference.
/// </summary>
internal sealed class ClientSession : IClientSession
{
    internal const string CausalityTokenHeader = "rgn-causality-token";

    private string? _token;
    private int _closed;

    internal ClientSession(bool causalConsistency)
    {
        CausalConsistency = causalConsistency;
    }

    public string? CausalityToken => Volatile.Read(ref _token);

    public bool CausalConsistency { get; }

    /// <summary>The token to send on the next operation, or null; using a closed session is a caller bug.</summary>
    internal string? TokenToSend
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
            return CausalConsistency ? CausalityToken : null;
        }
    }

    /// <summary>Takes the causality token of a response's trailers, when present.</summary>
    internal void Observe(Metadata trailers)
    {
        string? token = trailers.GetValue(CausalityTokenHeader);
        if (string.IsNullOrEmpty(token))
        {
            return;
        }

        while (true)
        {
            string? current = Volatile.Read(ref _token);
            if (!Newer(token, current) || Interlocked.CompareExchange(ref _token, token, current) == current)
            {
                return;
            }
        }
    }

    /// <summary>Whether <paramref name="token"/> is above <paramref name="current"/> (PD-768); a token that does not parse replaces nothing but an unparsable one.</summary>
    internal static bool Newer(string token, string? current)
    {
        if (current is null)
        {
            return true;
        }

        (ulong Wall, ulong Logical)? a = Parse(token), b = Parse(current);
        return b is null || (a is { } x && x.CompareTo(b.Value) > 0);
    }

    private static (ulong Wall, ulong Logical)? Parse(string token)
    {
        string[] parts = token.Split('.');
        return parts.Length == 3 && parts[0] == "1"
            && ulong.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out ulong wall)
            && ulong.TryParse(parts[2], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out ulong logical)
            ? (wall, logical)
            : null;
    }

    /// <summary>Closes the session (idempotent; there is no server-side state in R1).</summary>
    /// <returns>A completed task.</returns>
    public ValueTask DisposeAsync()
    {
        Volatile.Write(ref _closed, 1);
        return ValueTask.CompletedTask;
    }

    /// <summary>The session of an option, checked to be one of this driver's.</summary>
    internal static ClientSession? Of(IClientSession? session) => session switch
    {
        null => null,
        ClientSession s => s,
        _ => throw new ArgumentException("The session was not created by RustegonClient.StartSessionAsync.", nameof(session)),
    };
}
