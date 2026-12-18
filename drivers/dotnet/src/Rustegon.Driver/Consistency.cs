// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

namespace Rustegon.Driver;

/// <summary>
/// Read consistency of a client (dotnet-driver.md §3/§6, consistency.md §2 and §4); connection-string
/// option <c>readConsistency</c> (<c>linearizable</c> | <c>bounded_staleness</c> | <c>follower</c> |
/// <c>session</c> | <c>snapshot</c>, or a Cassandra alias such as <c>local_quorum</c>, case-insensitive).
/// Same values as Java's <c>ReadConsistency</c>. Null in the settings means the server default
/// (linearizable). The aliases map as consistency.md §4: <c>One</c>/<c>LocalOne</c> read like
/// <see cref="Follower"/>, the others like <see cref="Linearizable"/>, and <c>EachQuorum</c>/<c>All</c>
/// also select <see cref="WriteConcern.All"/> when no write concern is given (PD-769).
/// </summary>
public enum ReadConsistency
{
    /// <summary>Reads see every write committed before they started (leaseholder reads).</summary>
    Linearizable,

    /// <summary>Reads may lag by at most <see cref="RustegonClientSettings.MaxStaleness"/>.</summary>
    BoundedStaleness,

    /// <summary>Reads from any replica, without a staleness bound.</summary>
    Follower,

    /// <summary>Reads at least the session's causality token (read-your-writes within a session).</summary>
    Session,

    /// <summary>A consistent snapshot at the session's causality token, or now without one.</summary>
    Snapshot,

    /// <summary>Cassandra alias: <see cref="Follower"/>.</summary>
    One,

    /// <summary>Cassandra alias: <see cref="Follower"/>.</summary>
    LocalOne,

    /// <summary>Cassandra alias: <see cref="Linearizable"/>.</summary>
    Quorum,

    /// <summary>Cassandra alias: <see cref="Linearizable"/>.</summary>
    LocalQuorum,

    /// <summary>Cassandra alias: <see cref="Linearizable"/>; writes default to <see cref="WriteConcern.All"/>.</summary>
    EachQuorum,

    /// <summary>Cassandra alias: <see cref="Linearizable"/>; writes default to <see cref="WriteConcern.All"/>.</summary>
    All,

    /// <summary>Cassandra alias: <see cref="Linearizable"/>.</summary>
    Serial,

    /// <summary>Cassandra alias: <see cref="Linearizable"/>.</summary>
    LocalSerial,
}

/// <summary>
/// Write concern of a client (dotnet-driver.md §3, consistency.md); connection-string option
/// <c>writeConcern</c>. Same values as Java's <c>WriteConcern</c>. Null in the settings means the
/// server default (majority).
/// </summary>
public enum WriteConcern
{
    /// <summary>Acknowledged by a majority of the replicas.</summary>
    Majority,

    /// <summary>Acknowledged by every replica.</summary>
    All,

    /// <summary>Acknowledged by a majority in the local data centre.</summary>
    LocalDcMajority,

    /// <summary>Synchronously replicated across data centres.</summary>
    SyncCrossDc,

    /// <summary>Asynchronously replicated across data centres.</summary>
    AsyncCrossDc,
}
