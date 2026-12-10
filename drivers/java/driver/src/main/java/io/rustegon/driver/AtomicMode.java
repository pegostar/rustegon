// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

/** Atomicity of a bulk write (transactions.md §6, FR-BLK-001). */
public enum AtomicMode {
    /**
     * One transaction: a failed operation is rolled back alone and reported in {@code errors},
     * the others commit together; over the transaction limits the call fails with RGN-2004 and a
     * hint.
     */
    AUTO,
    /** All or nothing: any failed operation fails the call (detail {@code index}). */
    ATOMIC,
    /** Chunks of {@code chunkSize} operations, each committed in its own transaction. */
    NON_ATOMIC
}
