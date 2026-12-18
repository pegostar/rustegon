// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

/**
 * Read consistency of operations (proto {@code ReadConsistencyLevel}, consistency.md §2 and §4).
 * {@code null} in the settings means the server default (linearizable). The Cassandra aliases map
 * as consistency.md §4: {@code ONE}/{@code LOCAL_ONE} read like {@link #FOLLOWER}, the others like
 * {@link #LINEARIZABLE}, and {@code EACH_QUORUM}/{@code ALL} also select {@link WriteConcern#ALL}
 * when no write concern is given (PD-769).
 */
public enum ReadConsistency {
    /** Reads observe every write committed before they started. */
    LINEARIZABLE,
    /** Reads may be at most the configured staleness behind (needs a max staleness). */
    BOUNDED_STALENESS,
    /** Reads served by any replica at its latest applied state. */
    FOLLOWER,
    /** Reads at least the session's causality token (read-your-writes within a session). */
    SESSION,
    /** A consistent snapshot at the session's causality token, or now without one. */
    SNAPSHOT,
    /** Cassandra alias: {@link #FOLLOWER}. */
    ONE,
    /** Cassandra alias: {@link #FOLLOWER}. */
    LOCAL_ONE,
    /** Cassandra alias: {@link #LINEARIZABLE}. */
    QUORUM,
    /** Cassandra alias: {@link #LINEARIZABLE}. */
    LOCAL_QUORUM,
    /** Cassandra alias: {@link #LINEARIZABLE}; writes default to {@link WriteConcern#ALL}. */
    EACH_QUORUM,
    /** Cassandra alias: {@link #LINEARIZABLE}; writes default to {@link WriteConcern#ALL}. */
    ALL,
    /** Cassandra alias: {@link #LINEARIZABLE}. */
    SERIAL,
    /** Cassandra alias: {@link #LINEARIZABLE}. */
    LOCAL_SERIAL;

    /** The proto level this level or alias reads at (consistency.md §4). */
    ReadConsistency level() {
        return switch (this) {
            case ONE, LOCAL_ONE -> FOLLOWER;
            case QUORUM, LOCAL_QUORUM, EACH_QUORUM, ALL, SERIAL, LOCAL_SERIAL -> LINEARIZABLE;
            default -> this;
        };
    }

    /** The write concern this alias selects when none is given, {@code null} for none. */
    WriteConcern aliasConcern() {
        return this == EACH_QUORUM || this == ALL ? WriteConcern.ALL : null;
    }

    /** Connection-string spelling (lowercase snake case, as REST enumerations). */
    String wireName() {
        return name().toLowerCase(java.util.Locale.ROOT);
    }
}
