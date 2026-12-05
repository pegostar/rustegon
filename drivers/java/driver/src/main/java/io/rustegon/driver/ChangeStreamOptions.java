// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import java.time.Duration;

/**
 * Options of a change stream ({@code watch}; data-model.md §9, FR-CDC-001, PD-356).
 *
 * @param filter RGQL predicate over the event document, e.g.
 *     {@code op = 'update' AND fullDocument.status = 'paid'}, or {@code null} for every change
 * @param fullDocument deliver the document after the change ({@code insert}, {@code update})
 * @param fullDocumentBeforeChange deliver the document before the change ({@code update},
 *     {@code delete})
 * @param resumeAfter resume after this token ({@link ChangeStream#resumeToken()},
 *     {@link ChangeEvent#resumeToken()}), or {@code null} to start from now
 * @param resolvedInterval checkpoint interval, or {@code null} for the server's default (1 s;
 *     at most 60 s)
 */
public record ChangeStreamOptions(String filter, boolean fullDocument,
        boolean fullDocumentBeforeChange, byte[] resumeAfter, Duration resolvedInterval) {
    /**
     * Validates the options.
     *
     * @param filter RGQL predicate or {@code null}
     * @param fullDocument deliver the document after the change
     * @param fullDocumentBeforeChange deliver the document before the change
     * @param resumeAfter resume token or {@code null}
     * @param resolvedInterval checkpoint interval or {@code null}
     * @throws IllegalArgumentException if {@code resolvedInterval} is negative
     */
    public ChangeStreamOptions {
        if (resolvedInterval != null && resolvedInterval.isNegative()) {
            throw new IllegalArgumentException("resolvedInterval must not be negative");
        }
    }

    /**
     * Every change from now, without images.
     *
     * @return the options
     */
    public static ChangeStreamOptions defaults() {
        return new ChangeStreamOptions(null, false, false, null, null);
    }

    /**
     * These options with a filter.
     *
     * @param rgql RGQL predicate over the event document
     * @return the options
     */
    public ChangeStreamOptions filter(String rgql) {
        return new ChangeStreamOptions(rgql, fullDocument, fullDocumentBeforeChange, resumeAfter,
                resolvedInterval);
    }

    /**
     * These options with or without the document after the change.
     *
     * @param deliver deliver it
     * @return the options
     */
    public ChangeStreamOptions fullDocument(boolean deliver) {
        return new ChangeStreamOptions(filter, deliver, fullDocumentBeforeChange, resumeAfter,
                resolvedInterval);
    }

    /**
     * These options with or without the document before the change.
     *
     * @param deliver deliver it
     * @return the options
     */
    public ChangeStreamOptions fullDocumentBeforeChange(boolean deliver) {
        return new ChangeStreamOptions(filter, fullDocument, deliver, resumeAfter,
                resolvedInterval);
    }

    /**
     * These options resuming after a token.
     *
     * @param token the resume token
     * @return the options
     */
    public ChangeStreamOptions resumeAfter(byte[] token) {
        return new ChangeStreamOptions(filter, fullDocument, fullDocumentBeforeChange, token,
                resolvedInterval);
    }

    /**
     * These options with another checkpoint interval.
     *
     * @param interval the interval
     * @return the options
     * @throws IllegalArgumentException if {@code interval} is negative
     */
    public ChangeStreamOptions resolvedInterval(Duration interval) {
        return new ChangeStreamOptions(filter, fullDocument, fullDocumentBeforeChange,
                resumeAfter, interval);
    }

    /** A duration as the protocol's unsigned 32-bit milliseconds, saturating. */
    static int millis(Duration d) {
        return (int) Math.min(0xFFFF_FFFFL, d.toMillis());
    }
}
