// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rustegon.driver.rdoc.RDocument;
import io.rustegon.driver.testing.RustegonTestServer;
import java.time.Duration;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * TC-DRV-JAVA-036 (FR-CDC-001, FR-CDC-005, PD-356) against a real {@code rustegond} (PD-072
 * fixture; skipped without the binaries, fails under {@code CI=true}): what the shared
 * conformance cases TC-DRV-CONF-CHANGES-001…007 do not show.
 */
@Tag("integration")
class ChangeStreamIntegrationTest {
    private static final String DB = "cdc036";
    private static final String SUBSCRIPTION = "cdc036_s";

    /**
     * A stream idle for longer than the operation timeout, an event's database, commit timestamp and resume token, the stream's token following it,
     * {@code watch} refused on a transaction handle, the stored definition of a subscription,
     * the batch id kept by a redelivery and a closed consumer.
     */
    @Test
    @Timeout(120)
    void tc_drv_java_036_change_stream_and_subscription_details() throws InterruptedException {
        try (RustegonClient client = RustegonClient.create(
                RustegonTestServer.shared().adminSettings().build())) {
            client.dropDatabase(DB, DropOptions.whenExists());
            client.createDatabase(DB);
            RustegonDatabase db = client.database(DB);
            db.createCollection("c");
            RustegonCollection<RDocument> coll = db.collection("c");

            // A stream has no deadline: it outlives the client's operation timeout.
            try (RustegonClient quick = RustegonClient.create(RustegonTestServer.shared()
                    .adminSettings().defaultOperationTimeout(Duration.ofSeconds(2)).build());
                    ChangeStream idle = quick.database(DB).collection("c")
                            .watch(ChangeStreamOptions.defaults())) {
                Thread.sleep(2500);
                coll.insertOne(RDocument.of("_id", 0L));
                assertEquals(0L, idle.next().id());
            }

            ChangeEvent first;
            try (ChangeStream stream = coll.watch(ChangeStreamOptions.defaults()
                    .resolvedInterval(Duration.ofMillis(100)))) {
                assertEquals(0, stream.resumeToken().length, "opened from now");
                coll.insertOne(RDocument.of("_id", 1L));
                first = stream.next();
                assertNotNull(first);
                assertEquals("insert", first.operation());
                assertEquals(DB, first.database());
                assertEquals(1L, first.id());
                assertTrue(first.commitTimestamp().wall() != 0, "commit timestamp is set");
                assertTrue(first.resumeToken().length > 0);
                assertArrayEquals(first.resumeToken(), stream.resumeToken());
                stream.close();
                assertThrows(IllegalStateException.class, stream::next);
            }

            try (Transaction txn = client.beginTransaction()) {
                assertThrows(IllegalArgumentException.class,
                        () -> txn.collection(DB + ".c").watch(ChangeStreamOptions.defaults()));
            }

            SubscriptionInfo info = client.createSubscription(SUBSCRIPTION,
                    SubscriptionOptions.defaults().database(DB).collection("c")
                            .filter("op = 'insert'").fullDocument(true)
                            .ackTimeout(Duration.ofSeconds(7)).batchMax(10)
                            .startAfter(first.resumeToken()));
            assertEquals(DB, info.database());
            assertEquals("c", info.collection());
            assertEquals("op = 'insert'", info.filter());
            assertTrue(info.fullDocument());
            assertFalse(info.fullDocumentBeforeChange());
            assertFalse(info.concurrent());
            assertEquals(Duration.ofSeconds(7), info.ackTimeout());
            assertEquals(10, info.batchMax());
            assertEquals(1, info.frontiers().size());
            assertTrue(info.createdAtMs() > 0);
            assertTrue(client.listSubscriptions().stream()
                    .anyMatch(i -> i.name().equals(SUBSCRIPTION)));

            coll.insertOne(RDocument.of("_id", 2L));
            ChangeBatch delivered;
            try (SubscriptionConsumer w = client.consume(SUBSCRIPTION)) {
                delivered = w.next();
                assertEquals(1, delivered.events().size(), "started after the first insert");
                assertEquals(2L, delivered.events().get(0).id());
                assertNotNull(delivered.events().get(0).fullDocument());
            }
            SubscriptionConsumer w = client.consume(SUBSCRIPTION);
            ChangeBatch again = w.next();
            assertEquals(delivered.id(), again.id(), "a redelivery keeps the batch id");
            w.ack(again);
            w.close();
            w.close();
            assertThrows(IllegalStateException.class, w::next);
            assertThrows(IllegalStateException.class, () -> w.ack(again));

            assertTrue(client.deleteSubscription(SUBSCRIPTION));
            client.dropDatabase(DB);
        }
    }
}
