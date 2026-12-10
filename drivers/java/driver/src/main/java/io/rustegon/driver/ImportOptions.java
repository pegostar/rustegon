// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import java.util.Objects;

/**
 * Options of {@code importDocuments} (FR-BLK-002, PD-328).
 *
 * @param target what the import does with the collection (default {@link ImportTarget#CREATE})
 * @param generateIds documents without {@code _id} get a server-generated objectId (default
 *     {@code true}); otherwise they are refused with RGN-1001
 * @param skipValidation skip the collection's validator (default {@code false}; needs the
 *     {@code restore} privilege on {@code cluster})
 * @param batchBytes RDoc bytes per streamed batch, 1…4194304 (default 1 MiB); a batch is closed
 *     before a document that would push it over, a larger document goes alone
 */
public record ImportOptions(ImportTarget target, boolean generateIds, boolean skipValidation,
        int batchBytes) {
    /** Default {@link #batchBytes()}: 1 MiB. */
    public static final int DEFAULT_BATCH_BYTES = 1 << 20;
    /** Largest {@link #batchBytes()}: the server's 4 MiB message limit. */
    public static final int MAX_BATCH_BYTES = 4 << 20;

    /**
     * Validates the options.
     *
     * @param target what the import does with the collection
     * @param generateIds generate missing ids on the server
     * @param skipValidation skip the collection's validator
     * @param batchBytes RDoc bytes per batch, 1…4194304
     * @throws IllegalArgumentException if {@code batchBytes} is out of range
     */
    public ImportOptions {
        Objects.requireNonNull(target, "target");
        if (batchBytes < 1 || batchBytes > MAX_BATCH_BYTES) {
            throw new IllegalArgumentException("batchBytes must be in 1.." + MAX_BATCH_BYTES);
        }
    }

    /**
     * {@code CREATE}, generated ids, validated, 1 MiB batches.
     *
     * @return the options
     */
    public static ImportOptions defaults() {
        return new ImportOptions(ImportTarget.CREATE, true, false, DEFAULT_BATCH_BYTES);
    }

    /**
     * These options with another target.
     *
     * @param mode the target
     * @return the options
     */
    public ImportOptions target(ImportTarget mode) {
        return new ImportOptions(mode, generateIds, skipValidation, batchBytes);
    }

    /**
     * These options with or without server-generated ids.
     *
     * @param generate generate missing ids
     * @return the options
     */
    public ImportOptions generateIds(boolean generate) {
        return new ImportOptions(target, generate, skipValidation, batchBytes);
    }

    /**
     * These options with or without the validator.
     *
     * @param skip skip the validator
     * @return the options
     */
    public ImportOptions skipValidation(boolean skip) {
        return new ImportOptions(target, generateIds, skip, batchBytes);
    }

    /**
     * These options with another batch size.
     *
     * @param size RDoc bytes per batch, 1…4194304
     * @return the options
     * @throws IllegalArgumentException if {@code size} is out of range
     */
    public ImportOptions batchBytes(int size) {
        return new ImportOptions(target, generateIds, skipValidation, size);
    }
}
