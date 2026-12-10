// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import io.rustegon.driver.rdoc.RTimestamp;

/**
 * Result of {@code importDocuments} (FR-BLK-002, PD-328).
 *
 * @param documents documents imported
 * @param bytes bytes of the stored documents (RDoc)
 * @param visibleAt commit timestamp of the import ({@code wall} in nanoseconds since the Unix
 *     epoch): every document is visible at it and above, none below
 */
public record ImportResult(long documents, long bytes, RTimestamp visibleAt) {
}
