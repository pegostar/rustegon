// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.samples;

import io.rustegon.driver.CommitOutcomeUnknownException;
import io.rustegon.driver.Filters;
import io.rustegon.driver.RustegonClient;
import io.rustegon.driver.RustegonCollection;
import io.rustegon.driver.Updates;
import io.rustegon.driver.rdoc.RDocument;
import java.util.ArrayList;
import java.util.List;

/**
 * TC-CHAOS-020: transactions through faulty links, one line of outcome each. The contract is in
 * {@code scripts/chaos-drivers.sh}; the harness that breaks the links and checks the outcomes is
 * {@code tc_chaos_020_*} in {@code bins/rustegond/tests/cluster.rs}.
 */
public final class DriverChaos {
    private DriverChaos() {}

    /**
     * Runs four workers until the time is over.
     *
     * @param args unused
     * @throws InterruptedException if interrupted
     */
    public static void main(String[] args) throws InterruptedException {
        long base = Long.parseLong(System.getenv("CHAOS_BASE"));
        long end = System.nanoTime() + Long.parseLong(System.getenv("CHAOS_SECS")) * 1_000_000_000L;
        try (RustegonClient client = RustegonClient.create(System.getenv("RUSTEGON_URI"))) {
            List<Thread> workers = new ArrayList<>();
            for (long w = 0; w < 4; w++) {
                long worker = w;
                workers.add(Thread.ofVirtual().start(() -> work(client, base, worker, end)));
            }
            for (Thread worker : workers) {
                worker.join();
            }
        }
    }

    private static void work(RustegonClient client, long base, long w, long end) {
        for (long n = base + 100 + w; System.nanoTime() - end < 0; n += 4) {
            long id = n;
            String outcome;
            try {
                client.withTransaction(txn -> {
                    RustegonCollection<RDocument> items = txn.collection("items");
                    items.insertOne(RDocument.of("_id", id));
                    items.insertOne(RDocument.of("_id", id + 1_000_000_000L));
                    return items.updateOne(Filters.id(base + w), Updates.inc("n", 1L));
                });
                outcome = "committed " + id;
            } catch (CommitOutcomeUnknownException e) {
                outcome = "unknown " + id + " " + e;
            } catch (RuntimeException e) {
                outcome = "failed " + id + " " + e;
            }
            System.out.println(outcome);
        }
    }
}
