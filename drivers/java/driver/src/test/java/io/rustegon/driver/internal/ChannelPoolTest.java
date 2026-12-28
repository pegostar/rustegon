// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver.internal;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.rustegon.driver.TlsSettings;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/** TC-DRV-JAVA-019, the choice of a node (FR-DRV-005, retry.yaml R9). No connection is opened. */
class ChannelPoolTest {
    private static ChannelPool pool(int perEndpoint, String... endpoints) {
        return ChannelPool.open(List.of(endpoints), TlsSettings.disabled(), perEndpoint,
                new RequestInterceptor(Duration.ofSeconds(30)), "test", null);
    }

    /** The wait doubles, once per outage however many calls fail with it; an answer ends it. */
    @Test
    void tc_drv_java_019_an_unreachable_node_is_left_aside_longer_each_time() {
        try (ChannelPool pool = pool(1, "a:1")) {
            ChannelPool.Node node = pool.nodes().get(0);
            long now = System.nanoTime();
            for (int seconds : new int[] {5, 10, 20, 40, 60, 60, 60}) {
                long wait = TimeUnit.SECONDS.toNanos(seconds);
                node.eject(now);
                node.eject(now + 1);
                assertTrue(node.ejected(now + wait - 1), seconds + " s: too short");
                assertFalse(node.ejected(now + wait), seconds + " s: too long");
                now += wait;
            }
            node.eject(now);
            node.reached();
            assertFalse(node.ejected(now));
            node.eject(now);
            assertFalse(node.ejected(now + TimeUnit.SECONDS.toNanos(5)), "back to 5 s");
        }
    }

    @Test
    void tc_drv_java_019_an_ejected_or_failed_node_is_chosen_only_when_nothing_else_is_left() {
        try (ChannelPool pool = pool(2, "a:1", "b:1")) {
            ChannelPool.Node a = pool.nodes().get(0);
            ChannelPool.Node b = pool.nodes().get(1);
            a.eject();
            for (int i = 0; i < 50; i++) {
                ChannelPool.Lease lease = pool.acquire(null, List.of(), null, false);
                assertSame(b, lease.node());
                lease.close();
                assertSame(a, pool.acquire(a, List.of(), lease, true).node(), "a pinned call");
                assertSame(a, pool.acquire(null, List.of(b), lease, true).node(), "b tried");
            }
            b.eject();
            boolean seen = false;
            for (int i = 0; i < 200 && !seen; i++) {
                seen = pool.acquire(null, List.of(), null, false).node() == a;
            }
            assertTrue(seen, "with every node ejected all are candidates");
        }
    }

    @Test
    void tc_drv_java_019_a_retry_takes_another_node() {
        try (ChannelPool pool = pool(2, "a:1", "b:1")) {
            for (int i = 0; i < 50; i++) {
                ChannelPool.Lease failed = pool.acquire(null, List.of(), null, false);
                failed.close();
                assertNotSame(failed.node(),
                        pool.acquire(null, List.of(), failed, false).node());
            }
        }
    }

    /** Power of two choices: calls that stay open spread instead of piling up. */
    @Test
    void tc_drv_java_019_the_less_loaded_channel_is_preferred() {
        try (ChannelPool pool = pool(1, "a:1", "b:1")) {
            int a = 0;
            for (int i = 0; i < 1000; i++) {
                if (pool.acquire(null, List.of(), null, false).node() == pool.nodes().get(0)) {
                    a++;
                }
            }
            // A random choice alone is off by more than 50 once in 600 runs; this one hardly
            // ever by more than a few.
            assertTrue(Math.abs(a - 500) <= 25, "calls on the first node: " + a);
        }
    }
}
