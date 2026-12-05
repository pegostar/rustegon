// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import io.rustegon.driver.internal.proto.Document;
import io.rustegon.driver.rdoc.RDocReader;
import io.rustegon.driver.rdoc.RDocument;
import io.rustegon.driver.rdoc.RTimestamp;
import java.util.List;

/**
 * A committed change of one document (data-model.md §9, FR-CDC-001).
 *
 * @param operation {@code insert}, {@code update} or {@code delete}
 * @param database the database
 * @param collection the collection
 * @param id the document's {@code _id}
 * @param commitTimestamp commit timestamp of the change ({@code wall} in nanoseconds since the
 *     Unix epoch)
 * @param updatedFields {@code update}: the fields set, with their new values; else {@code null}
 * @param removedFields {@code update}: the paths removed; else empty
 * @param fullDocument the document after the change when asked for, else {@code null}
 * @param fullDocumentBeforeChange the document before the change when asked for, else
 *     {@code null}
 * @param reason {@code user}, or {@code ttl} for a document deleted by expiry
 * @param resumeToken resumes after this event ({@link ChangeStreamOptions#resumeAfter(byte[])})
 */
public record ChangeEvent(String operation, String database, String collection, Object id,
        RTimestamp commitTimestamp, RDocument updatedFields, List<String> removedFields,
        RDocument fullDocument, RDocument fullDocumentBeforeChange, String reason,
        byte[] resumeToken) {

    static ChangeEvent of(io.rustegon.driver.internal.proto.ChangeEvent e) {
        var u = e.getUpdateDescription();
        return new ChangeEvent(e.getOp(), e.getDatabase(), e.getCollection(),
                e.hasKey() ? Ast.decode(e.getKey()) : null,
                new RTimestamp(e.getCommitTs().getWallNs(), e.getCommitTs().getLogical()),
                u.hasUpdated() ? document(u.getUpdated()) : null,
                List.copyOf(u.getRemovedList()),
                e.hasFullDocument() ? document(e.getFullDocument()) : null,
                e.hasFullDocumentBeforeChange() ? document(e.getFullDocumentBeforeChange())
                        : null,
                e.getReason(), e.getResumeToken().toByteArray());
    }

    private static RDocument document(Document d) {
        return RDocReader.decode(d.getRdoc().toByteArray());
    }
}
