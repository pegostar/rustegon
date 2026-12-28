// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import io.rustegon.driver.internal.ChannelPool;
import java.time.Duration;

/**
 * What a database, collection or transaction handle adds to its calls: the session whose
 * causality token travels with them, the transaction they join, and the per-handle overrides of
 * the operation timeout, read consistency and write concern ({@code null} = the client setting).
 * Handles are immutable; {@code with…} methods derive new contexts.
 *
 * @param node the node the calls go to (retry.yaml R9), {@code null} for any
 * @param pinned whether no other node can serve them, even when {@code node} cannot be reached
 */
record OpContext(ClientSession session, String txnId, Duration timeout,
        ReadConsistency readConsistency, Duration maxStaleness, WriteConcern writeConcern,
        ChannelPool.Node node, boolean pinned) {
    /** No session, no transaction, the client's settings. */
    static final OpContext NONE = new OpContext(null, null, null, null, null, null,
            null, false);

    OpContext withSession(ClientSession s) {
        return new OpContext(s, txnId, timeout, readConsistency, maxStaleness, writeConcern, node,
                pinned);
    }

    /** Calls of transaction {@code id}, which lives on the node {@code on}. */
    OpContext withTxn(String id, ChannelPool.Node on) {
        return new OpContext(session, id, timeout, readConsistency, maxStaleness, writeConcern,
                on, true);
    }

    /** Only {@code on} can serve the calls: it holds their cursor. */
    OpContext onlyOn(ChannelPool.Node on) {
        return new OpContext(session, txnId, timeout, readConsistency, maxStaleness, writeConcern,
                on, true);
    }

    /** {@code on} knows most about the calls; any other node when it cannot be reached. */
    OpContext firstOn(ChannelPool.Node on) {
        return new OpContext(session, txnId, timeout, readConsistency, maxStaleness, writeConcern,
                on, false);
    }

    OpContext withTimeout(Duration t) {
        return new OpContext(session, txnId, t, readConsistency, maxStaleness, writeConcern, node,
                pinned);
    }

    OpContext withReadConsistency(ReadConsistency rc, Duration staleness) {
        return new OpContext(session, txnId, timeout, rc, staleness, writeConcern, node, pinned);
    }

    OpContext withWriteConcern(WriteConcern wc) {
        return new OpContext(session, txnId, timeout, readConsistency, maxStaleness, wc, node,
                pinned);
    }
}
