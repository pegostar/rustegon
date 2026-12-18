// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver.internal;

/**
 * Causality tokens {@code 1.<wall_ns>.<logical>} (protocol.md §2, PD-768): a session keeps the
 * largest it saw, by (wall, logical), so an older answer arriving last does not move it back.
 */
public final class CausalityTokens {
    private CausalityTokens() {
    }

    /**
     * The larger of two tokens; a token that does not parse loses to one that does.
     *
     * @param current the kept token, possibly {@code null}
     * @param seen the token just received
     * @return the token to keep
     */
    public static String max(String current, String seen) {
        long[] a = parse(current);
        long[] b = parse(seen);
        if (a == null) {
            return seen;
        }
        if (b == null) {
            return current;
        }
        int wall = Long.compareUnsigned(b[0], a[0]);
        return wall > 0 || (wall == 0 && Long.compareUnsigned(b[1], a[1]) > 0) ? seen : current;
    }

    private static long[] parse(String token) {
        if (token == null) {
            return null;
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || !"1".equals(parts[0])) {
            return null;
        }
        try {
            return new long[] {Long.parseUnsignedLong(parts[1]), Long.parseUnsignedLong(parts[2])};
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
