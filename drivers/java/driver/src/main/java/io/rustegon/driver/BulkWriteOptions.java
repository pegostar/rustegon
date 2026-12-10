// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import java.util.Objects;

/**
 * Options of {@code bulkWrite} (transactions.md §6, FR-BLK-001, PD-071).
 *
 * @param ordered stop at the first failed operation (default) or attempt all
 * @param atomic atomicity of the bulk (default {@link AtomicMode#AUTO}); ignored inside a
 *     transaction, which is atomic
 * @param chunkSize operations per committed chunk with {@link AtomicMode#NON_ATOMIC} (0: the
 *     server default, 1000)
 */
public record BulkWriteOptions(boolean ordered, AtomicMode atomic, int chunkSize) {
    /**
     * Validates the options.
     *
     * @param ordered stop at the first failed operation or attempt all
     * @param atomic atomicity of the bulk
     * @param chunkSize operations per chunk (0: the server default)
     */
    public BulkWriteOptions {
        Objects.requireNonNull(atomic, "atomic");
        if (chunkSize < 0) {
            throw new IllegalArgumentException("chunkSize must not be negative");
        }
    }

    /**
     * Options with the default atomicity ({@link AtomicMode#AUTO}).
     *
     * @param ordered stop at the first failed operation or attempt all
     */
    public BulkWriteOptions(boolean ordered) {
        this(ordered, AtomicMode.AUTO, 0);
    }

    /**
     * Ordered (the default).
     *
     * @return the options
     */
    public static BulkWriteOptions defaults() {
        return new BulkWriteOptions(true);
    }

    /**
     * Unordered: every operation is attempted.
     *
     * @return the options
     */
    public static BulkWriteOptions unordered() {
        return new BulkWriteOptions(false);
    }

    /**
     * These options with another atomicity.
     *
     * @param mode the atomicity
     * @return the options
     */
    public BulkWriteOptions atomic(AtomicMode mode) {
        return new BulkWriteOptions(ordered, mode, chunkSize);
    }

    /**
     * These options with another chunk size ({@link AtomicMode#NON_ATOMIC} only).
     *
     * @param size operations per committed chunk, positive
     * @return the options
     */
    public BulkWriteOptions chunkSize(int size) {
        if (size <= 0) {
            throw new IllegalArgumentException("chunkSize must be positive");
        }
        return new BulkWriteOptions(ordered, atomic, size);
    }
}
