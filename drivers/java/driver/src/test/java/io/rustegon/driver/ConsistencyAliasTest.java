// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.rustegon.driver.internal.CausalityTokens;
import org.junit.jupiter.api.Test;

/** TC-CON-004 (FR-CON-003, consistency.md §4, PD-769) and the session token rule of PD-768. */
class ConsistencyAliasTest {
    private static ReadConsistency parse(String value) {
        return RustegonClientSettings.fromConnectionString("rustegon://h/?readConsistency=" + value)
                .readConsistency().orElseThrow();
    }

    @Test
    void tc_con_004_levels_and_aliases_map_as_section_4() {
        assertEquals(ReadConsistency.SESSION, parse("session").level());
        assertEquals(ReadConsistency.SNAPSHOT, parse("SNAPSHOT").level());
        for (String follower : new String[] {"ONE", "local_one"}) {
            assertEquals(ReadConsistency.FOLLOWER, parse(follower).level(), follower);
            assertNull(parse(follower).aliasConcern(), follower);
        }
        for (String linear : new String[] {"QUORUM", "local_quorum", "SERIAL", "local_serial"}) {
            assertEquals(ReadConsistency.LINEARIZABLE, parse(linear).level(), linear);
            assertNull(parse(linear).aliasConcern(), linear);
        }
        for (String all : new String[] {"EACH_QUORUM", "all"}) {
            assertEquals(ReadConsistency.LINEARIZABLE, parse(all).level(), all);
            assertEquals(WriteConcern.ALL, parse(all).aliasConcern(), all);
        }
    }

    @Test
    void tc_con_003_session_keeps_the_largest_token() {
        assertEquals("1.5.0", CausalityTokens.max(null, "1.5.0"));
        assertEquals("1.5.1", CausalityTokens.max("1.5.0", "1.5.1"));
        assertEquals("1.10.0", CausalityTokens.max("1.9.7", "1.10.0"));
        assertEquals("1.5.1", CausalityTokens.max("1.5.1", "1.5.0"));
        assertEquals("1.5.0", CausalityTokens.max("1.5.0", "garbage"));
        assertEquals("1.5.0", CausalityTokens.max("garbage", "1.5.0"));
    }
}
