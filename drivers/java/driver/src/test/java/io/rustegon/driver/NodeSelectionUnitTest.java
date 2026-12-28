// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rustegon.driver.internal.ChannelPool;
import io.rustegon.driver.internal.RequestInterceptor;
import io.rustegon.driver.rdoc.RDocument;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * TC-DRV-JAVA-019, several nodes (FR-DRV-005; retry.yaml R9 and R10, DEC-066, DEC-067): what the
 * scenarios of {@code retry.yaml} cannot script, because a node stops or hangs in the middle.
 */
@Timeout(60)
class NodeSelectionUnitTest {
    private static final String REFUSED = "Connection refused: connect to 127.0.0.1:1";

    private static FakeServer fake(Map<String, List<Map<String, Object>>> script, int nodes)
            throws IOException {
        return new FakeServer(script, y -> ConformanceValues.value(y, r -> null, s -> s), nodes);
    }

    private static RustegonClientSettings.Builder settings(List<String> endpoints) {
        return RustegonClientSettings.builder().endpoints(endpoints)
                .tls(TlsSettings.disabled()).defaultDatabase("fake")
                .credential(RustegonCredential.apiKey("rgn_fake_key"));
    }

    /**
     * Two answers of an insert are lost, the first with the words of a refused connection (they
     * must not count as "nothing was sent"); then the node refuses connections.
     */
    private static RustegonException insertLostTwice(int nodes) throws Exception {
        try (FakeServer server = fake(Map.of("DocumentService.Insert", List.of(
                Map.of("transport", "UNAVAILABLE", "message", REFUSED),
                Map.of("delayMs", 1000, "transport", "UNAVAILABLE", "message", "again"))), nodes);
                RustegonClient client = RustegonClient.create(settings(server.endpoints())
                        .maxRetries(3).build())) {
            Thread killer = Thread.ofVirtual().start(() -> {
                while (server.calls("DocumentService.Insert").size() < 2) {
                    Thread.onSpinWait();
                }
                server.refuse(server.calls("DocumentService.Insert").get(0).node);
            });
            RustegonException e = assertThrows(UnavailableException.class, () ->
                    client.database().collection("c").insertOne(RDocument.of("_id", 1)));
            killer.join();
            List<FakeServer.Call> calls = server.calls("DocumentService.Insert");
            assertEquals(2, calls.size());
            assertEquals(calls.get(0).node, calls.get(1).node);
            return e;
        }
    }

    /** No other node is asked, and the caller sees the first error: the outcome is unknown. */
    @Test
    void tc_drv_java_019_a_lost_write_is_not_sent_elsewhere_when_its_node_is_gone()
            throws Exception {
        assertEquals(REFUSED, insertLostTwice(3).getMessage());
    }

    /** With one known node R9 does not apply: the retries go on and the last error surfaces. */
    @Test
    void tc_drv_java_019_with_one_node_a_lost_write_keeps_its_retries() throws Exception {
        Throwable t = insertLostTwice(1);
        while (t.getCause() != null) {
            t = t.getCause();
        }
        assertInstanceOf(ConnectException.class, t);
    }

    /** PD-122: whatever the error says, the commit was sent, so the callback never runs twice. */
    @Test
    void tc_drv_java_019_the_text_of_an_error_does_not_make_a_commit_unsent() throws Exception {
        try (FakeServer server = fake(Map.of("TransactionService.Commit",
                List.of(Map.of("transport", "UNAVAILABLE", "message", REFUSED))), 1);
                RustegonClient client = RustegonClient.create(settings(server.endpoints())
                        .build())) {
            AtomicInteger runs = new AtomicInteger();
            client.withTransaction(txn -> runs.incrementAndGet());
            assertEquals(1, runs.get());
            assertEquals(1, server.calls("TransactionService.Status").size());
        }
    }

    /** The commit is lost with its node; another node knows the outcome. */
    @Test
    void tc_drv_java_019_status_of_a_lost_commit_goes_to_another_node() throws Exception {
        try (FakeServer server = fake(Map.of("DocumentService.Get",
                List.of(Map.of("ok", Map.of()))), 3);
                RustegonClient client = RustegonClient.create(settings(server.endpoints())
                        .maxRetries(3).build());
                Transaction txn = client.beginTransaction()) {
            int node = server.calls("TransactionService.Begin").get(0).node;
            server.stop(node);
            assertThrows(UnavailableException.class, () -> txn.collection("c").findById(1));
            CommitOutcomeUnknownException e = assertThrows(CommitOutcomeUnknownException.class,
                    txn::commit);
            assertEquals(TransactionOutcome.COMMITTED, e.resolve());
            assertEquals(0, server.calls("DocumentService.Get").size());
            assertEquals(0, server.calls("TransactionService.Commit").size());
            assertNotEquals(node, server.calls("TransactionService.Status").get(0).node);
        }
    }

    /** A node that accepts connections and says nothing: the driver's own connect timeout. */
    @Test
    void tc_drv_java_019_a_node_that_does_not_connect_in_time_is_skipped() throws Exception {
        try (FakeServer server = fake(Map.of(), 1);
                ServerSocket silent = new ServerSocket(0, 50,
                        InetAddress.getLoopbackAddress())) {
            List<String> endpoints = List.of("127.0.0.1:" + silent.getLocalPort(),
                    server.endpoint());
            for (int i = 1; i <= 8; i++) {
                try (RustegonClient client = RustegonClient.create(settings(endpoints)
                        .connectTimeout(Duration.ofMillis(300)).maxRetries(0)
                        .retryWrites(false).build())) {
                    client.database().collection("c").insertOne(RDocument.of("_id", i));
                    assertEquals(i, server.calls("DocumentService.Insert").size());
                }
            }
        }
    }

    /** The input of an import is consumed once: a node that took none of it must not lose any. */
    @Test
    void tc_drv_java_019_an_import_skips_an_unreachable_node() throws Exception {
        try (FakeServer server = fake(Map.of(), 1); Socket down = new Socket()) {
            down.bind(new InetSocketAddress("127.0.0.1", 0));
            List<String> endpoints = List.of("127.0.0.1:" + down.getLocalPort(),
                    server.endpoint());
            for (int i = 0; i < 6; i++) {
                try (RustegonClient client = RustegonClient.create(settings(endpoints).build())) {
                    RustegonException e = assertThrows(RustegonException.class,
                            () -> client.database().collection("c").importDocuments(
                                    List.of(RDocument.of("_id", 1))));
                    // The fake server has no ImportService: its refusal shows that it was asked.
                    assertTrue(e.getMessage().contains("rustegon.v1.ImportService"),
                            e.toString());
                }
            }
        }
    }

    @Test
    void tc_drv_java_019_discovery_runs_once_and_its_failure_is_not_reported() throws Exception {
        try (FakeServer server = fake(Map.of("SessionService.GetServerInfo",
                List.of(Map.of("error", Map.of("code", 5001, "retryable", false)))), 1);
                RustegonClient client = RustegonClient.create(settings(server.endpoints())
                        .build())) {
            client.ping();
            client.ping();
            assertEquals(1, server.calls("SessionService.GetServerInfo").size());
        }
    }

    /** Seeds stay; discovered nodes keep their channels while announced and leave when not. */
    @Test
    void tc_drv_java_019_announced_nodes_come_and_go_and_the_endpoints_stay() {
        RustegonClientSettings s = settings(List.of("a:1")).build();
        ChannelPool pool = ChannelPool.open(s.endpoints(), s.tls(), 1,
                new RequestInterceptor(Duration.ofSeconds(30)), "test", null);
        Operations ops = new Operations(s, pool, new SessionAuth(null, null, false));
        try {
            ops.announced(List.of("A:1", "b:1", "no address:", "c:1"));
            assertEquals(List.of("a:1", "b:1", "c:1"), addresses(pool));
            ChannelPool.Node c = pool.nodes().get(2);
            ops.announced(List.of("c:1", "d:1"));
            assertEquals(List.of("a:1", "c:1", "d:1"), addresses(pool));
            assertSame(c, pool.nodes().get(1));
            ops.announced(List.of());
            assertEquals(List.of("a:1", "c:1", "d:1"), addresses(pool), "an empty answer");
        } finally {
            ops.close();
        }
    }

    private static List<String> addresses(ChannelPool pool) {
        return pool.nodes().stream().map(ChannelPool.Node::address).toList();
    }
}
