// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import java.util.List;

/**
 * A batch of a subscription; acknowledge it with {@link SubscriptionConsumer#ack(ChangeBatch)}.
 *
 * @param id the batch id (the same when the batch is delivered again)
 * @param events the events, at most the subscription's {@code batchMax}
 */
public record ChangeBatch(long id, List<ChangeEvent> events) {
}
