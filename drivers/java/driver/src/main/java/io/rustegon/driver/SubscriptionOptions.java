// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import com.google.protobuf.ByteString;
import io.rustegon.driver.internal.proto.ChangeScope;
import io.rustegon.driver.internal.proto.CreateSubscriptionRequest;
import io.rustegon.driver.internal.proto.SubscriptionMode;
import io.rustegon.driver.internal.proto.SubscriptionSpec;
import java.time.Duration;

/**
 * Definition of a data subscription ({@code createSubscription}; data-model.md §9, FR-CDC-005,
 * PD-356).
 *
 * @param database database of the scope, or {@code null} for the whole cluster
 * @param collection collection of the scope, or {@code null} for the whole database
 * @param filter RGQL predicate over the event document, or {@code null}
 * @param fullDocument deliver the document after the change
 * @param fullDocumentBeforeChange deliver the document before the change
 * @param concurrentPartitions {@code concurrent} mode with this many partitions (0 = the
 *     server's default, 8): several consumers at a time, order kept per document; {@code null}:
 *     {@code single} mode, total order
 * @param ackTimeout time before an unacknowledged batch is delivered again, or {@code null}
 *     (60 s)
 * @param batchMax events per batch, or {@code null} (4096, the maximum)
 * @param startAfter start after this resume token, or {@code null} to start from now
 */
public record SubscriptionOptions(String database, String collection, String filter,
        boolean fullDocument, boolean fullDocumentBeforeChange, Integer concurrentPartitions,
        Duration ackTimeout, Integer batchMax, byte[] startAfter) {
    /**
     * Validates the options.
     *
     * @param database database of the scope or {@code null}
     * @param collection collection of the scope or {@code null}
     * @param filter RGQL predicate or {@code null}
     * @param fullDocument deliver the document after the change
     * @param fullDocumentBeforeChange deliver the document before the change
     * @param concurrentPartitions partitions of the {@code concurrent} mode or {@code null}
     * @param ackTimeout acknowledgement timeout or {@code null}
     * @param batchMax events per batch or {@code null}
     * @param startAfter resume token or {@code null}
     * @throws IllegalArgumentException for a negative number or duration
     */
    public SubscriptionOptions {
        if ((concurrentPartitions != null && concurrentPartitions < 0)
                || (batchMax != null && batchMax < 0)
                || (ackTimeout != null && ackTimeout.isNegative())) {
            throw new IllegalArgumentException(
                    "concurrentPartitions, batchMax and ackTimeout must not be negative");
        }
    }

    /**
     * The whole cluster from now, {@code single} mode, no filter or images, the server's
     * limits.
     *
     * @return the options
     */
    public static SubscriptionOptions defaults() {
        return new SubscriptionOptions(null, null, null, false, false, null, null, null, null);
    }

    /**
     * These options scoped to a database.
     *
     * @param name the database
     * @return the options
     */
    public SubscriptionOptions database(String name) {
        return new SubscriptionOptions(name, collection, filter, fullDocument,
                fullDocumentBeforeChange, concurrentPartitions, ackTimeout, batchMax, startAfter);
    }

    /**
     * These options scoped to a collection (of {@link #database()}).
     *
     * @param name the collection
     * @return the options
     */
    public SubscriptionOptions collection(String name) {
        return new SubscriptionOptions(database, name, filter, fullDocument,
                fullDocumentBeforeChange, concurrentPartitions, ackTimeout, batchMax, startAfter);
    }

    /**
     * These options with a filter.
     *
     * @param rgql RGQL predicate over the event document
     * @return the options
     */
    public SubscriptionOptions filter(String rgql) {
        return new SubscriptionOptions(database, collection, rgql, fullDocument,
                fullDocumentBeforeChange, concurrentPartitions, ackTimeout, batchMax, startAfter);
    }

    /**
     * These options with or without the document after the change.
     *
     * @param deliver deliver it
     * @return the options
     */
    public SubscriptionOptions fullDocument(boolean deliver) {
        return new SubscriptionOptions(database, collection, filter, deliver,
                fullDocumentBeforeChange, concurrentPartitions, ackTimeout, batchMax, startAfter);
    }

    /**
     * These options with or without the document before the change.
     *
     * @param deliver deliver it
     * @return the options
     */
    public SubscriptionOptions fullDocumentBeforeChange(boolean deliver) {
        return new SubscriptionOptions(database, collection, filter, fullDocument, deliver,
                concurrentPartitions, ackTimeout, batchMax, startAfter);
    }

    /**
     * These options in {@code concurrent} mode.
     *
     * @param partitions the partitions (0 = the server's default)
     * @return the options
     * @throws IllegalArgumentException if {@code partitions} is negative
     */
    public SubscriptionOptions concurrent(int partitions) {
        return new SubscriptionOptions(database, collection, filter, fullDocument,
                fullDocumentBeforeChange, partitions, ackTimeout, batchMax, startAfter);
    }

    /**
     * These options with another acknowledgement timeout.
     *
     * @param timeout the timeout
     * @return the options
     * @throws IllegalArgumentException if {@code timeout} is negative
     */
    public SubscriptionOptions ackTimeout(Duration timeout) {
        return new SubscriptionOptions(database, collection, filter, fullDocument,
                fullDocumentBeforeChange, concurrentPartitions, timeout, batchMax, startAfter);
    }

    /**
     * These options with another batch size.
     *
     * @param events events per batch
     * @return the options
     * @throws IllegalArgumentException if {@code events} is negative
     */
    public SubscriptionOptions batchMax(int events) {
        return new SubscriptionOptions(database, collection, filter, fullDocument,
                fullDocumentBeforeChange, concurrentPartitions, ackTimeout, events, startAfter);
    }

    /**
     * These options starting after a resume token.
     *
     * @param token the resume token
     * @return the options
     */
    public SubscriptionOptions startAfter(byte[] token) {
        return new SubscriptionOptions(database, collection, filter, fullDocument,
                fullDocumentBeforeChange, concurrentPartitions, ackTimeout, batchMax, token);
    }

    CreateSubscriptionRequest request(String name) {
        SubscriptionSpec.Builder s = SubscriptionSpec.newBuilder().setName(name)
                .setScope(ChangeScope.newBuilder()
                        .setDatabase(database == null ? "" : database)
                        .setCollection(collection == null ? "" : collection))
                .setFilter(filter == null ? "" : filter)
                .setFullDocument(fullDocument)
                .setFullDocumentBeforeChange(fullDocumentBeforeChange)
                .setMode(concurrentPartitions == null ? SubscriptionMode.SUBSCRIPTION_MODE_SINGLE
                        : SubscriptionMode.SUBSCRIPTION_MODE_CONCURRENT)
                .setPartitions(concurrentPartitions == null ? 0 : concurrentPartitions)
                .setAckTimeoutMs(ackTimeout == null ? 0 : ChangeStreamOptions.millis(ackTimeout))
                .setBatchMax(batchMax == null ? 0 : batchMax);
        return CreateSubscriptionRequest.newBuilder().setSpec(s)
                .setStartFrom(startAfter == null ? ByteString.EMPTY
                        : ByteString.copyFrom(startAfter)).build();
    }
}
