// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rustegon.driver.rdoc.ObjectId;
import io.rustegon.driver.rdoc.RDocument;
import io.rustegon.driver.testing.RustegonTestServer;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * TC-DRV-JAVA-031…034: the bulk import fast path {@code importDocuments} (FR-BLK-002, PD-328)
 * against a real {@code rustegond} (PD-072 fixture, {@code RUSTEGON_BIN_DIR}; skipped without
 * the binaries, fails under {@code CI=true}), plus the client-side option checks.
 */
@Tag("integration")
class ImportIntegrationTest {
    private static final String DB = "import_it";

    private static RustegonClient client() {
        return RustegonClient.create(RustegonTestServer.shared().adminSettings().build());
    }

    private static RustegonDatabase freshDatabase(RustegonClient client, String name) {
        client.createDatabase(name);
        return client.database(name);
    }

    @Test
    void tc_drv_java_031_create_streams_several_batches_and_generates_ids() {
        try (RustegonClient client = client()) {
            client.dropDatabase(DB + "_031", DropOptions.whenExists());
            RustegonDatabase db = freshDatabase(client, DB + "_031");
            List<RDocument> input = new ArrayList<>();
            for (int i = 0; i < 250; i++) {
                RDocument d = new RDocument();
                // Every fifth document has no _id: the server generates it.
                if (i % 5 != 0) {
                    d.append("_id", "d" + i);
                }
                input.add(d.append("n", i).append("pad", "x".repeat(40)));
            }
            // ~70 bytes per document and 2 KiB batches: about ten ImportBatch messages.
            ImportResult r = db.collection("items").importDocuments(input,
                    ImportOptions.defaults().batchBytes(2048));

            assertEquals(250, r.documents());
            assertTrue(r.bytes() > 0);
            assertNotNull(r.visibleAt());
            assertTrue(r.visibleAt().wall() != 0, "visibleAt is set");
            List<RDocument> stored = db.collection("items").find().toList();
            assertEquals(250, stored.size());
            Set<Integer> generated = stored.stream()
                    .filter(d -> d.get("_id") instanceof ObjectId)
                    .map(d -> ((Number) d.get("n")).intValue()).collect(Collectors.toSet());
            assertEquals(50, generated.size());
            assertTrue(generated.stream().allMatch(n -> n % 5 == 0));
            client.dropDatabase(DB + "_031");
        }
    }

    @Test
    void tc_drv_java_032_replace_empty_keeps_indexes_and_refuses_a_non_empty_target() {
        try (RustegonClient client = client()) {
            client.dropDatabase(DB + "_032", DropOptions.whenExists());
            RustegonDatabase db = freshDatabase(client, DB + "_032");
            db.createCollection("people");
            RustegonCollection<RDocument> people = db.collection("people");
            people.createIndex("by_email", IndexKeys.asc("email"),
                    CreateIndexOptions.uniqueIndex());
            ImportOptions replace = ImportOptions.defaults().target(ImportTarget.REPLACE_EMPTY);

            ImportResult r = people.importDocuments(List.of(
                    RDocument.of("_id", "a").append("email", "a@x"),
                    RDocument.of("_id", "b").append("email", "b@x")), replace);
            assertEquals(2, r.documents());
            assertEquals("b@x", people.findById("b").orElseThrow().get("email"));
            assertTrue(people.listIndexes().stream().anyMatch(i -> i.name().equals("by_email")));
            // The unique index of the replaced collection is still enforced.
            assertThrows(DuplicateKeyException.class,
                    () -> people.insertOne(RDocument.of("_id", "c").append("email", "a@x")));

            RustegonException e = assertThrows(RustegonException.class,
                    () -> people.importDocuments(List.of(RDocument.of("_id", "z")), replace));
            assertEquals(1031, e.code());
            assertEquals("not_empty", e.details().get("reason"));
            assertEquals(2, people.find().toList().size(), "the target is unchanged");
            assertFalse(people.findById("z").isPresent());
            client.dropDatabase(DB + "_032");
        }
    }

    @Test
    void tc_drv_java_033_duplicate_id_leaves_no_collection() {
        try (RustegonClient client = client()) {
            client.dropDatabase(DB + "_033", DropOptions.whenExists());
            RustegonDatabase db = freshDatabase(client, DB + "_033");
            RustegonException e = assertThrows(RustegonException.class,
                    () -> db.collection("dups").importDocuments(List.of(
                            RDocument.of("_id", 1L), RDocument.of("_id", 2L),
                            RDocument.of("_id", 1L))));
            assertEquals(1005, e.code());
            assertInstanceOf(DuplicateKeyException.class, e);
            assertFalse(db.listCollectionNames().contains("dups"), "nothing was imported");
            client.dropDatabase(DB + "_033");
        }
    }

    @Test
    void tc_drv_java_034_batch_bytes_out_of_range_is_refused_before_any_call() {
        assertThrows(IllegalArgumentException.class,
                () -> ImportOptions.defaults().batchBytes(0));
        assertThrows(IllegalArgumentException.class,
                () -> ImportOptions.defaults().batchBytes(4_194_305));
        assertDoesNotThrow(() -> ImportOptions.defaults().batchBytes(1));
        assertDoesNotThrow(() -> ImportOptions.defaults().batchBytes(4_194_304));
        ImportOptions d = ImportOptions.defaults();
        assertEquals(ImportTarget.CREATE, d.target());
        assertTrue(d.generateIds());
        assertFalse(d.skipValidation());
        assertEquals(1_048_576, d.batchBytes());
    }
}
