// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

import io.rustegon.driver.RustegonClient;
import io.rustegon.driver.RustegonCollection;
import io.rustegon.driver.rdoc.RDocument;
import java.util.Arrays;
import java.util.Locale;

/** BM-DRV-01, the Java driver's side: the contract is in {@code scripts/bench-drivers.sh}. */
public final class PointReads {
    private PointReads() {}

    public static void main(String[] args) {
        double[] micros = new double[20_000];
        try (RustegonClient client = RustegonClient.create(System.getenv("RUSTEGON_URI"))) {
            RustegonCollection<RDocument> items = client.database().collection("point_reads");
            for (int n = 0; n < 30_000; n++) {
                long begun = System.nanoTime();
                boolean found = items.findById(n * 7919L % 1000).isPresent();
                long took = System.nanoTime() - begun;
                if (!found) {
                    throw new IllegalStateException("a document is missing");
                }
                if (n >= 10_000) {
                    micros[n - 10_000] = took / 1e3;
                }
            }
        }
        Arrays.sort(micros);
        System.out.printf(Locale.ROOT, "%.1f %.1f%n", micros[9_999], micros[19_799]);
    }
}
