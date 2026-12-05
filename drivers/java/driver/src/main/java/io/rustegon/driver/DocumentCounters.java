// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import io.rustegon.driver.internal.proto.CounterIncrement;
import io.rustegon.driver.internal.proto.CountersRequest;
import io.rustegon.driver.internal.proto.CountersResponse;
import io.rustegon.driver.internal.proto.DocumentServiceGrpc;
import java.util.List;
import java.util.Objects;

/**
 * The counters of one document (data-model.md §10, PD-323), obtained with
 * {@link RustegonCollection#counters(Object)} without I/O. Every call is one
 * {@code DocumentService.Counters} request, inside the transaction of a handle obtained from a
 * {@link Transaction}. The document must exist (RGN-1030 otherwise). Immutable and thread-safe.
 */
public final class DocumentCounters {
    private final RustegonCollection<?> collection;
    private final Object id;

    DocumentCounters(RustegonCollection<?> collection, Object id) {
        this.collection = collection;
        this.id = id;
    }

    /**
     * Adds {@code delta} to a counter (a counter never incremented starts at 0).
     *
     * @param name the counter name
     * @param delta the delta (negative decrements)
     * @throws RustegonException on failure (RGN-1030 when the document does not exist)
     */
    public void increment(String name, long delta) {
        send(request().addIncrements(CounterIncrement.newBuilder().setName(nonEmpty(name))
                .setDelta(delta)), Operations.Kind.WRITE);
    }

    /**
     * Adds 1 to a counter.
     *
     * @param name the counter name
     * @throws RustegonException on failure
     */
    public void increment(String name) {
        increment(name, 1);
    }

    /**
     * Reads counters.
     *
     * @param names the counters to read, in this order; {@code null} reads every counter of the
     *     document, in name order
     * @return the counters ({@link CounterValue#value()} {@code null} = never incremented)
     * @throws RustegonException on failure
     */
    public List<CounterValue> get(List<String> names) {
        CountersRequest.Builder r = request();
        if (names != null) {
            names.forEach(n -> r.addNames(nonEmpty(n)));
        }
        CountersResponse resp = send(r, Operations.Kind.READ);
        return resp.getCountersList().stream()
                .map(c -> new CounterValue(c.getName(), c.hasValue() ? c.getValue() : null))
                .toList();
    }

    /**
     * Reads every counter of the document, in name order.
     *
     * @return the counters
     * @throws RustegonException on failure
     */
    public List<CounterValue> get() {
        return get(null);
    }

    /**
     * Deletes a counter (an absent counter is no error); a later increment starts again from 0.
     *
     * @param name the counter name
     * @throws RustegonException on failure
     */
    public void delete(String name) {
        send(request().addDeletes(nonEmpty(name)), Operations.Kind.WRITE);
    }

    private CountersRequest.Builder request() {
        CountersRequest.Builder r = CountersRequest.newBuilder()
                .setDatabase(collection.database().name()).setCollection(collection.name())
                .setId(Ast.value(id));
        String txn = collection.context().txnId();
        if (txn != null) {
            r.setTxnId(txn);
        }
        return r;
    }

    // An increment is not idempotent by itself; like the other writes it is retried with the
    // same request id on every attempt, so the server applies it once.
    private CountersResponse send(CountersRequest.Builder r, Operations.Kind kind) {
        return collection.database().ops().unary(DocumentServiceGrpc.getCountersMethod(),
                r.build(), kind, collection.context());
    }

    private static String nonEmpty(String name) {
        if (Objects.requireNonNull(name, "name").isEmpty()) {
            throw new IllegalArgumentException("a counter name must not be empty");
        }
        return name;
    }
}
