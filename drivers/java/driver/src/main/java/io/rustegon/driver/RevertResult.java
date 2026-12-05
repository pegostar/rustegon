// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

/**
 * Result of {@link RustegonCollection#revert(Object, String)} (data-model.md §11, PD-323).
 *
 * @param document the new version (with a new {@code _rev})
 * @param inserted whether the document was deleted and has been inserted again
 * @param <T> the document type
 */
public record RevertResult<T>(T document, boolean inserted) {}
