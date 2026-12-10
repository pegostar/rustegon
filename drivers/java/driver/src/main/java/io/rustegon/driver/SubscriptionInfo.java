// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import com.google.protobuf.ByteString;
import io.rustegon.driver.internal.proto.SubscriptionMode;
import io.rustegon.driver.internal.proto.SubscriptionSpec;
import java.time.Duration;
import java.util.List;

/**
 * A data subscription as the server stores it (FR-CDC-005).
 *
 * @param name the name
 * @param database database of the scope, or {@code null} for the cluster
 * @param collection collection of the scope, or {@code null} for the database
 * @param filter the filter, or {@code null}
 * @param fullDocument delivers the document after the change
 * @param fullDocumentBeforeChange delivers the document before the change
 * @param concurrent {@code concurrent} mode (else {@code single})
 * @param partitions the partitions (1 in {@code single} mode)
 * @param ackTimeout the acknowledgement timeout
 * @param batchMax events per batch
 * @param frontiers the acknowledged position of each partition, as resume tokens
 * @param createdAtMs creation time, Unix milliseconds
 */
public record SubscriptionInfo(String name, String database, String collection, String filter,
        boolean fullDocument, boolean fullDocumentBeforeChange, boolean concurrent,
        int partitions, Duration ackTimeout, int batchMax, List<byte[]> frontiers,
        long createdAtMs) {

    static SubscriptionInfo of(io.rustegon.driver.internal.proto.SubscriptionInfo i) {
        SubscriptionSpec s = i.getSpec();
        return new SubscriptionInfo(s.getName(), text(s.getScope().getDatabase()),
                text(s.getScope().getCollection()), text(s.getFilter()), s.getFullDocument(),
                s.getFullDocumentBeforeChange(),
                s.getMode() == SubscriptionMode.SUBSCRIPTION_MODE_CONCURRENT, s.getPartitions(),
                Duration.ofMillis(Integer.toUnsignedLong(s.getAckTimeoutMs())), s.getBatchMax(),
                i.getFrontiersList().stream().map(ByteString::toByteArray).toList(),
                i.getCreatedAtMs());
    }

    private static String text(String s) {
        return s.isEmpty() ? null : s;
    }
}
