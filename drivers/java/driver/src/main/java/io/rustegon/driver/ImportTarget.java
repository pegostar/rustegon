// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

/**
 * What {@code importDocuments} does with its target collection (FR-BLK-002, PD-328).
 */
public enum ImportTarget {
    /** The collection must not exist; the import creates it (a plain collection). */
    CREATE,
    /**
     * The collection exists and is empty; it is replaced by one with the same options, indexes
     * and validator (else RGN-1031, {@code details().get("reason")} = {@code not_empty}).
     */
    REPLACE_EMPTY
}
