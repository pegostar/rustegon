// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rustegon.driver.internal.proto.CountersRequest;
import io.rustegon.driver.internal.proto.GetRevisionRequest;
import io.rustegon.driver.internal.proto.ListDeletedRevisionsRequest;
import io.rustegon.driver.internal.proto.ListRevisionsRequest;
import io.rustegon.driver.internal.proto.RevertRequest;
import io.rustegon.driver.rdoc.RDocReader;
import io.rustegon.driver.rdoc.RDocument;
import io.rustegon.driver.testing.RustegonTestServer;
import java.io.IOException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.Consumer;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * TC-DRV-JAVA-035 (FR-CNT-001, FR-REV-001, FR-REV-002, PD-323): document counters and
 * revisions. On the fake server: {@code counters(id)} does no I/O, every counter call is one
 * {@code DocumentService.Counters} request with only its own part set, a transaction-bound
 * handle sends its id, replies are decoded (absent value / revision = {@code null} / empty).
 * Against {@code rustegond}: counters add up, are read in request or name order, deleted and
 * restarted, and need the document (RGN-1030); with revisions on, replaces keep the previous
 * versions, a revision is read by its {@code _rev} and reverted, and a deleted document's
 * revisions stay in the revision bin until a revert inserts it again.
 */
class CountersRevisionsTest {
    @SuppressWarnings("unchecked")
    private static <T> T last(FakeServer server, String rpc) {
        List<FakeServer.Call> calls = server.calls(rpc);
        assertFalse(calls.isEmpty(), "no " + rpc);
        return (T) calls.get(calls.size() - 1).request;
    }

    @Test
    void tc_drv_java_035_counters_and_revisions_requests_and_replies() throws IOException {
        Map<String, List<Map<String, Object>>> script = Map.of(
                "DocumentService.Counters", List.of(Map.of("ok", Map.of("counters", List.of(
                        Map.of("name", "a", "value", 3), Map.of("name", "b"))))),
                "DocumentService.ListRevisions", List.of(Map.of("ok", Map.of("revisions",
                        List.of(Map.of("_id", 1, "n", 1))))),
                "DocumentService.Revert", List.of(Map.of("ok", Map.of("document",
                        Map.of("_id", 1, "n", 0), "inserted", true))));
        try (FakeServer server = new FakeServer(script,
                        y -> ConformanceValues.value(y, r -> null, s -> s));
                RustegonClient client = RustegonClient.create(RustegonClientSettings.builder()
                        .endpoints(server.endpoint()).tls(TlsSettings.disabled())
                        .defaultDatabase("fake")
                        .credential(RustegonCredential.apiKey("rgn_fake_key")).build())) {
            RustegonCollection<RDocument> c = client.database().collection("c");

            DocumentCounters counters = c.counters(7L);
            assertTrue(server.calls("DocumentService.Counters").isEmpty(), "counters() is no I/O");
            counters.increment("views");
            CountersRequest inc = last(server, "DocumentService.Counters");
            assertEquals("fake", inc.getDatabase());
            assertEquals("c", inc.getCollection());
            assertEquals(7L, RDocReader.decodeValue(inc.getId().getRdocValue().toByteArray()));
            assertEquals("views", inc.getIncrements(0).getName());
            assertEquals(1L, inc.getIncrements(0).getDelta());
            assertEquals(0, inc.getNamesCount() + inc.getDeletesCount());
            assertFalse(inc.hasTxnId());

            assertEquals(List.of(new CounterValue("a", 3L), new CounterValue("b", null)),
                    counters.get(List.of("a", "b")));
            CountersRequest get = last(server, "DocumentService.Counters");
            assertEquals(List.of("a", "b"), get.getNamesList());
            assertEquals(0, get.getIncrementsCount());
            counters.get();
            assertEquals(0, ((CountersRequest) last(server, "DocumentService.Counters"))
                    .getNamesCount());
            counters.delete("a");
            CountersRequest del = last(server, "DocumentService.Counters");
            assertEquals(List.of("a"), del.getDeletesList());
            assertEquals(0, del.getIncrementsCount());

            // Invalid arguments fail before any I/O.
            int before = server.calls("DocumentService.Counters").size();
            assertThrows(IllegalArgumentException.class, () -> counters.increment("", 1));
            assertThrows(IllegalArgumentException.class, () -> c.getRevision(1, ""));
            assertThrows(IllegalArgumentException.class, () -> c.listRevisions(1, -1));
            assertEquals(before, server.calls("DocumentService.Counters").size());
            assertTrue(server.calls("DocumentService.GetRevision").isEmpty());

            assertEquals(List.of(RDocument.of("_id", 1L).append("n", 1L)), c.listRevisions(1, 5));
            assertEquals(5, ((ListRevisionsRequest) last(server,
                    "DocumentService.ListRevisions")).getLimit());
            assertEquals(Optional.empty(), c.getRevision(1, "r1"));
            assertEquals("r1", ((GetRevisionRequest) last(server, "DocumentService.GetRevision"))
                    .getRev());
            RevertResult<RDocument> reverted = c.revert(1, "r1");
            assertTrue(reverted.inserted());
            assertEquals(RDocument.of("_id", 1L).append("n", 0L), reverted.document());
            assertEquals(List.of(), c.listDeletedRevisions());

            // A collection of a transaction sends its id on every request.
            try (Transaction txn = client.beginTransaction()) {
                RustegonCollection<RDocument> tc = txn.collection("c");
                tc.counters(7L).increment("views", 2);
                tc.listRevisions(1, null);
                tc.getRevision(1, "r1");
                tc.revert(1, "r1");
                tc.listDeletedRevisions();
                assertEquals(FakeServer.TXN_ID, ((CountersRequest) last(server,
                        "DocumentService.Counters")).getTxnId());
                ListRevisionsRequest list = last(server, "DocumentService.ListRevisions");
                assertEquals(FakeServer.TXN_ID, list.getTxnId());
                assertFalse(list.hasLimit());
                assertEquals(FakeServer.TXN_ID, ((GetRevisionRequest) last(server,
                        "DocumentService.GetRevision")).getTxnId());
                assertEquals(FakeServer.TXN_ID, ((RevertRequest) last(server,
                        "DocumentService.Revert")).getTxnId());
                assertEquals(FakeServer.TXN_ID, ((ListDeletedRevisionsRequest) last(server,
                        "DocumentService.ListDeletedRevisions")).getTxnId());
                txn.commit();
            }
        }
    }

    private static void withDatabase(Consumer<RustegonDatabase> body) {
        RustegonTestServer server = RustegonTestServer.shared();
        String name = "java_cr_" + HexFormat.of().toHexDigits(
                ThreadLocalRandom.current().nextInt());
        try (RustegonClient client = RustegonClient.create(server.adminSettings().build())) {
            client.createDatabase(name);
            try {
                body.accept(client.database(name));
            } finally {
                client.dropDatabase(name, DropOptions.whenExists());
            }
        }
    }

    @Test
    @Tag("integration")
    void tc_drv_java_035_counters_increment_get_delete_against_rustegond() {
        withDatabase(db -> {
            db.createCollection("items");
            RustegonCollection<RDocument> items = db.collection("items");
            items.insertOne(RDocument.of("_id", 1L));
            DocumentCounters counters = items.counters(1L);
            counters.increment("views", 5);
            counters.increment("views", -2);
            counters.increment("likes");
            assertEquals(List.of(new CounterValue("views", 3L), new CounterValue("nope", null)),
                    counters.get(List.of("views", "nope")));
            assertEquals(List.of(new CounterValue("likes", 1L), new CounterValue("views", 3L)),
                    counters.get());

            counters.delete("views");
            counters.delete("views");
            assertEquals(List.of(new CounterValue("views", null)), counters.get(List.of("views")));
            counters.increment("views", 2);
            assertEquals(List.of(new CounterValue("views", 2L)), counters.get(List.of("views")));

            // Counters are not fields of the document.
            RDocument stored = items.findById(1L).orElseThrow();
            assertFalse(stored.containsKey("views") || stored.containsKey("likes"));

            RustegonClientException missing = assertThrows(RustegonClientException.class,
                    () -> items.counters(9L).increment("views"));
            assertEquals(1030, missing.code());
            assertEquals("NotFound", missing.name());
            assertThrows(RustegonClientException.class, () -> items.counters(9L).get());
        });
    }

    @Test
    @Tag("integration")
    void tc_drv_java_035_revisions_list_get_revert_and_deleted_bin_against_rustegond() {
        withDatabase(db -> {
            db.createCollection("items");
            RustegonCollection<RDocument> items = db.collection("items");
            items.insertOne(RDocument.of("_id", 1L).append("n", 0L));
            try (Cursor<RDocument> ignored = db.query(
                    "ALTER COLLECTION items SET REVISIONS (ENABLED)", Params.empty(),
                    RDocument.class)) {
                ignored.forEachRemaining(r -> { });
            }

            String rev0 = (String) items.findById(1L).orElseThrow().get("_rev");
            items.replaceOne(Filters.id(1L), RDocument.of("n", 1L));
            items.replaceOne(Filters.id(1L), RDocument.of("n", 2L));

            assertEquals(List.of(1L, 0L), items.listRevisions(1L, null).stream()
                    .map(d -> d.get("n")).toList());
            assertEquals(List.of(1L), items.listRevisions(1L, 1).stream()
                    .map(d -> d.get("n")).toList());
            assertEquals(0L, items.getRevision(1L, rev0).orElseThrow().get("n"));

            RevertResult<RDocument> reverted = items.revert(1L, rev0);
            assertFalse(reverted.inserted());
            assertEquals(0L, reverted.document().get("n"));
            String rev = (String) reverted.document().get("_rev");
            assertNotEquals(rev0, rev);

            // The revision bin: a deleted document keeps its revisions; a revert inserts it.
            assertEquals(List.of(), items.listDeletedRevisions());
            items.deleteOne(Filters.id(1L));
            assertEquals(List.of(0L), items.listDeletedRevisions().stream()
                    .map(d -> d.get("n")).toList());
            assertTrue(items.revert(1L, rev).inserted());
            assertEquals(List.of(), items.listDeletedRevisions());

            RustegonClientException invalid = assertThrows(RustegonClientException.class,
                    () -> items.getRevision(1L, "not-a-rev"));
            assertEquals(1001, invalid.code());
        });
    }
}
