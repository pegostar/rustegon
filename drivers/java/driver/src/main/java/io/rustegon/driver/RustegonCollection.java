// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import com.google.protobuf.ByteString;
import io.rustegon.driver.internal.ErrorMapper;
import io.rustegon.driver.internal.proto.AstCreateIndex;
import io.rustegon.driver.internal.proto.AstIndexKey;
import io.rustegon.driver.internal.proto.AstIndexType;
import io.rustegon.driver.internal.proto.AstPath;
import io.rustegon.driver.internal.proto.AstQualifiedName;
import io.rustegon.driver.internal.proto.AstSegment;
import io.rustegon.driver.internal.proto.BulkAtomicMode;
import io.rustegon.driver.internal.proto.BulkDelete;
import io.rustegon.driver.internal.proto.BulkInsert;
import io.rustegon.driver.internal.proto.BulkReplace;
import io.rustegon.driver.internal.proto.BulkUpdate;
import io.rustegon.driver.internal.proto.BulkUpsert;
import io.rustegon.driver.internal.proto.BulkWriteRequest;
import io.rustegon.driver.internal.proto.BulkWriteResponse;
import io.rustegon.driver.internal.proto.CreateIndexRequest;
import io.rustegon.driver.internal.proto.DeleteRequest;
import io.rustegon.driver.internal.proto.Document;
import io.rustegon.driver.internal.proto.DocumentServiceGrpc;
import io.rustegon.driver.internal.proto.DropIndexRequest;
import io.rustegon.driver.internal.proto.GetRequest;
import io.rustegon.driver.internal.proto.GetResponse;
import io.rustegon.driver.internal.proto.ImportBatch;
import io.rustegon.driver.internal.proto.ImportHeader;
import io.rustegon.driver.internal.proto.ImportRequest;
import io.rustegon.driver.internal.proto.ImportResponse;
import io.rustegon.driver.internal.proto.ImportServiceGrpc;
import io.rustegon.driver.internal.proto.GetRevisionRequest;
import io.rustegon.driver.internal.proto.GetRevisionResponse;
import io.rustegon.driver.internal.proto.IndexBuildProgressRequest;
import io.rustegon.driver.internal.proto.InsertRequest;
import io.rustegon.driver.internal.proto.InsertResponse;
import io.rustegon.driver.internal.proto.ListDeletedRevisionsRequest;
import io.rustegon.driver.internal.proto.ListIndexesRequest;
import io.rustegon.driver.internal.proto.ListRevisionsRequest;
import io.rustegon.driver.internal.proto.ReplaceRequest;
import io.rustegon.driver.internal.proto.RevertRequest;
import io.rustegon.driver.internal.proto.RevertResponse;
import io.rustegon.driver.internal.proto.SchemaServiceGrpc;
import io.rustegon.driver.internal.proto.UpdateRequest;
import io.rustegon.driver.internal.proto.UpdateResponse;
import io.rustegon.driver.internal.proto.UpsertRequest;
import io.rustegon.driver.internal.proto.Value;
import io.rustegon.driver.internal.proto.WriteOptions;
import io.rustegon.driver.internal.proto.WriteResult;
import io.rustegon.driver.rdoc.RDocReader;
import io.rustegon.driver.rdoc.RDocument;
import io.rustegon.driver.rdoc.RTimestamp;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;

/**
 * A collection handle (java-driver.md §3; {@code Collection.*} of the model). Creating one does
 * no I/O. Immutable and thread-safe.
 *
 * <p>Routing (PD-070): a filter that is exactly {@link Filters#id(Object)} sends single-document
 * writes to the by-id calls of {@code DocumentService} ({@code Update}, {@code Replace},
 * {@code Upsert}, {@code Delete}); any other filter runs an RGQL statement built as an AST
 * ({@code UPDATE … LIMIT 1} for the {@code …One} variants, which writes the matching document
 * with the lowest {@code _id}). Handles obtained from a {@link Transaction} run every call
 * inside it.
 *
 * @param <T> the document type
 */
public final class RustegonCollection<T> {
    /** Poll period while an index builds. */
    private static final long INDEX_POLL_MILLIS = 50;

    private final RustegonDatabase db;
    private final String name;
    private final DocCodec<T> codec;
    private final OpContext ctx;

    RustegonCollection(RustegonDatabase db, String name, DocCodec<T> codec, OpContext ctx) {
        this.db = db;
        this.name = Objects.requireNonNull(name, "name");
        this.codec = codec;
        this.ctx = ctx;
    }

    /**
     * The collection name.
     *
     * @return the name
     */
    public String name() {
        return name;
    }

    /**
     * The database handle.
     *
     * @return the database
     */
    public RustegonDatabase database() {
        return db;
    }

    OpContext context() {
        return ctx;
    }

    DocCodec<T> codec() {
        return codec;
    }

    private Operations ops() {
        return db.ops();
    }

    private RustegonCollection<T> with(OpContext c) {
        return new RustegonCollection<>(db, name, codec, c);
    }

    /**
     * This collection with calls carrying the causality token of {@code session} (PD-069).
     *
     * @param session the session
     * @return the handle
     */
    public RustegonCollection<T> withSession(ClientSession session) {
        return with(ctx.withSession(Objects.requireNonNull(session, "session")));
    }

    /**
     * This collection with another operation deadline.
     *
     * @param timeout a positive duration
     * @return the handle
     */
    public RustegonCollection<T> withTimeout(Duration timeout) {
        return with(ctx.withTimeout(RustegonDatabase.positive(timeout)));
    }

    /**
     * This collection with another read consistency (reads outside transactions).
     *
     * @param level the level
     * @return the handle
     */
    public RustegonCollection<T> withReadConsistency(ReadConsistency level) {
        return withReadConsistency(level, null);
    }

    /**
     * This collection with another read consistency and staleness bound.
     *
     * @param level the level
     * @param maxStaleness the bound, or {@code null}
     * @return the handle
     */
    public RustegonCollection<T> withReadConsistency(ReadConsistency level,
            Duration maxStaleness) {
        return with(ctx.withReadConsistency(RustegonDatabase.checkConsistency(level,
                maxStaleness), maxStaleness));
    }

    /**
     * This collection with another write concern (writes outside transactions).
     *
     * @param concern the concern
     * @return the handle
     */
    public RustegonCollection<T> withWriteConcern(WriteConcern concern) {
        return with(ctx.withWriteConcern(Objects.requireNonNull(concern, "concern")));
    }

    // ------------------------------------------------------------------ requests

    private Document document(T value) {
        return Document.newBuilder().setRdoc(Ast.document(codec.toDocument(
                Objects.requireNonNull(value, "document")))).build();
    }

    private WriteOptions writeOptions() {
        return WriteOptions.newBuilder().setWriteConcern(ops().writeConcern(ctx)).build();
    }

    private String txn() {
        return ctx.txnId();
    }

    // ------------------------------------------------------------------ inserts and reads

    /**
     * Inserts a document ({@code DocumentService.Insert}); a missing {@code _id} is generated
     * by the server (an objectId, placed first).
     *
     * @param document the document
     * @return the id
     * @throws DuplicateKeyException if the id exists
     * @throws RustegonException on other failures
     */
    public InsertOneResult insertOne(T document) {
        return new InsertOneResult(insert(List.of(document)).get(0));
    }

    /**
     * Inserts documents atomically: one failure (e.g. a duplicate id) inserts none.
     *
     * @param documents the documents (at least one)
     * @return the ids, in input order
     * @throws RustegonException on failure
     */
    public InsertManyResult insertMany(List<? extends T> documents) {
        return new InsertManyResult(insert(documents));
    }

    private List<Object> insert(List<? extends T> documents) {
        if (documents.isEmpty()) {
            throw new IllegalArgumentException("nothing to insert");
        }
        InsertRequest.Builder r = InsertRequest.newBuilder().setDatabase(db.name())
                .setCollection(name).setOptions(writeOptions());
        for (T d : documents) {
            r.addDocuments(document(d));
        }
        if (txn() != null) {
            r.setTxnId(txn());
        }
        InsertResponse resp = ops().unary(DocumentServiceGrpc.getInsertMethod(), r.build(),
                Operations.Kind.WRITE, ctx);
        List<Object> ids = new ArrayList<>(resp.getResultsCount());
        for (WriteResult w : resp.getResultsList()) {
            ids.add(Ast.decode(w.getId()));
        }
        return ids;
    }

    /**
     * Reads the document with id {@code id} ({@code DocumentService.Get}).
     *
     * @param id the id
     * @return the document, empty when none has the id
     * @throws RustegonException on failure
     */
    public Optional<T> findById(Object id) {
        GetRequest.Builder r = GetRequest.newBuilder().setDatabase(db.name()).setCollection(name)
                .setId(Ast.value(id));
        if (txn() != null) {
            r.setTxnId(txn());
        }
        var consistency = ops().readConsistency(ctx);
        if (consistency != null) {
            r.setConsistency(consistency);
        }
        GetResponse resp = ops().unary(DocumentServiceGrpc.getGetMethod(), r.build(),
                Operations.Kind.READ, ctx);
        return resp.hasDocument() ? Optional.of(decode(resp.getDocument())) : Optional.empty();
    }

    private T decode(Document d) {
        return codec.fromDocument(RDocReader.decode(d.getRdoc().toByteArray()));
    }

    /**
     * A query on the documents matching {@code filter}; runs when its result is read.
     *
     * @param filter the filter ({@link Filters})
     * @return the query
     */
    public FindIterable<T> find(Filter filter) {
        return new FindIterable<>(this, filter);
    }

    /**
     * A query on every document.
     *
     * @return the query
     */
    public FindIterable<T> find() {
        return find(Filters.empty());
    }

    // ------------------------------------------------------------------ updates

    /**
     * Updates the matching document with the lowest {@code _id}.
     *
     * @param filter the filter
     * @param update the operators ({@link Updates})
     * @return the counts
     * @throws RustegonException on failure (RGN-2009 for a stale {@code ifRev})
     */
    public UpdateResult updateOne(Filter filter, Update update) {
        return updateOne(filter, update, UpdateOptions.defaults());
    }

    /**
     * Updates the matching document with the lowest {@code _id}.
     *
     * @param filter the filter
     * @param update the operators
     * @param options options ({@code ifRev} needs {@link Filters#id(Object)})
     * @return the counts
     * @throws RustegonException on failure
     */
    public UpdateResult updateOne(Filter filter, Update update, UpdateOptions options) {
        if (filter.isId()) {
            Ast.ParamSink params = Ast.ParamSink.of("u");
            UpdateRequest.Builder r = UpdateRequest.newBuilder().setDatabase(db.name())
                    .setCollection(name).setId(Ast.value(filter.idValue()))
                    .addAllOperations(update.toAst(params)).putAllParams(params.params())
                    .setOptions(writeOptions());
            if (options.ifRev() != null) {
                r.setIfRev(options.ifRev());
            }
            if (txn() != null) {
                r.setTxnId(txn());
            }
            UpdateResponse resp = ops().unary(DocumentServiceGrpc.getUpdateMethod(), r.build(),
                    Operations.Kind.WRITE, ctx);
            return new UpdateResult(resp.getMatched() ? 1 : 0, resp.getModified() ? 1 : 0, null);
        }
        return statementUpdate(filter, update, true, options.ifRev());
    }

    /**
     * Updates every matching document (the empty filter updates the whole collection).
     *
     * @param filter the filter
     * @param update the operators
     * @return the counts
     * @throws RustegonException on failure
     */
    public UpdateResult updateMany(Filter filter, Update update) {
        return statementUpdate(filter, update, false, null);
    }

    /**
     * Updates every matching document.
     *
     * @param filter the filter
     * @param update the operators
     * @param options options ({@code ifRev} is not available here)
     * @return the counts
     * @throws RustegonException on failure
     */
    public UpdateResult updateMany(Filter filter, Update update, UpdateOptions options) {
        return statementUpdate(filter, update, false, options.ifRev());
    }

    private UpdateResult statementUpdate(Filter filter, Update update, boolean one,
            String ifRev) {
        if (ifRev != null) {
            throw new IllegalArgumentException("ifRev needs a Filters.id filter");
        }
        Map<String, Value> params = new LinkedHashMap<>();
        long n = db.executeWrite(Statements.update(name, filter, update, one,
                new Ast.ParamSink("f", params), new Ast.ParamSink("u", params)), params, ctx);
        return new UpdateResult(n, n, null);
    }

    /**
     * Replaces the matching document with the lowest {@code _id}, keeping its {@code _id}.
     *
     * @param filter the filter
     * @param replacement the new document
     * @return the counts
     * @throws RustegonException on failure
     */
    public UpdateResult replaceOne(Filter filter, T replacement) {
        return replaceOne(filter, replacement, ReplaceOptions.defaults());
    }

    /**
     * Replaces the matching document with the lowest {@code _id}; with {@code upsert} (which
     * needs {@link Filters#id(Object)}) inserts it when missing.
     *
     * @param filter the filter
     * @param replacement the new document
     * @param options options
     * @return the counts, and the id of an inserted document
     * @throws RustegonException on failure
     */
    public UpdateResult replaceOne(Filter filter, T replacement, ReplaceOptions options) {
        if (options.upsert() || filter.isId()) {
            if (!filter.isId()) {
                throw new IllegalArgumentException("upsert needs a Filters.id filter");
            }
            return replaceById(filter.idValue(), replacement, options);
        }
        if (options.ifRev() != null) {
            throw new IllegalArgumentException("ifRev needs a Filters.id filter");
        }
        Map<String, Value> params = new LinkedHashMap<>();
        long n = db.executeWrite(Statements.update(name, filter,
                Update.replaceWith(codec.toDocument(Objects.requireNonNull(replacement,
                        "replacement"))), true, new Ast.ParamSink("f", params),
                new Ast.ParamSink("u", params)), params, ctx);
        return new UpdateResult(n, n, null);
    }

    private UpdateResult replaceById(Object id, T replacement, ReplaceOptions options) {
        if (options.upsert()) {
            // The document's _id selects the target: put the filter's id first.
            RDocument doc = new RDocument().append("_id", id);
            codec.toDocument(Objects.requireNonNull(replacement, "replacement")).forEach(
                    (k, v) -> {
                        if (!"_id".equals(k)) {
                            doc.put(k, v);
                        }
                    });
            UpsertRequest.Builder r = UpsertRequest.newBuilder().setDatabase(db.name())
                    .setCollection(name).setDocument(Document.newBuilder()
                            .setRdoc(Ast.document(doc))).setOptions(writeOptions());
            if (options.ifRev() != null) {
                r.setIfRev(options.ifRev());
            }
            if (txn() != null) {
                r.setTxnId(txn());
            }
            boolean inserted = ops().unary(DocumentServiceGrpc.getUpsertMethod(), r.build(),
                    Operations.Kind.WRITE, ctx).getInserted();
            return inserted ? new UpdateResult(0, 0, id) : new UpdateResult(1, 1, null);
        }
        ReplaceRequest.Builder r = ReplaceRequest.newBuilder().setDatabase(db.name())
                .setCollection(name).setId(Ast.value(id)).setDocument(document(replacement))
                .setOptions(writeOptions());
        if (options.ifRev() != null) {
            r.setIfRev(options.ifRev());
        }
        if (txn() != null) {
            r.setTxnId(txn());
        }
        boolean matched = ops().unary(DocumentServiceGrpc.getReplaceMethod(), r.build(),
                Operations.Kind.WRITE, ctx).getMatched();
        return matched ? new UpdateResult(1, 1, null) : new UpdateResult(0, 0, null);
    }

    // ------------------------------------------------------------------ deletes

    /**
     * Deletes the matching document with the lowest {@code _id}.
     *
     * @param filter the filter
     * @return the count (0 or 1)
     * @throws RustegonException on failure
     */
    public DeleteResult deleteOne(Filter filter) {
        return deleteOne(filter, DeleteOptions.defaults());
    }

    /**
     * Deletes the matching document with the lowest {@code _id}.
     *
     * @param filter the filter
     * @param options options ({@code ifRev} needs {@link Filters#id(Object)})
     * @return the count (0 or 1)
     * @throws RustegonException on failure
     */
    public DeleteResult deleteOne(Filter filter, DeleteOptions options) {
        if (filter.isId()) {
            DeleteRequest.Builder r = DeleteRequest.newBuilder().setDatabase(db.name())
                    .setCollection(name).setId(Ast.value(filter.idValue()))
                    .setOptions(writeOptions());
            if (options.ifRev() != null) {
                r.setIfRev(options.ifRev());
            }
            if (txn() != null) {
                r.setTxnId(txn());
            }
            return new DeleteResult(ops().unary(DocumentServiceGrpc.getDeleteMethod(), r.build(),
                    Operations.Kind.WRITE, ctx).getDeleted() ? 1 : 0);
        }
        return statementDelete(filter, true, options.ifRev());
    }

    /**
     * Deletes every matching document (the empty filter empties the collection).
     *
     * @param filter the filter
     * @return the count
     * @throws RustegonException on failure
     */
    public DeleteResult deleteMany(Filter filter) {
        return statementDelete(filter, false, null);
    }

    /**
     * Deletes every matching document.
     *
     * @param filter the filter
     * @param options options ({@code ifRev} is not available here)
     * @return the count
     * @throws RustegonException on failure
     */
    public DeleteResult deleteMany(Filter filter, DeleteOptions options) {
        return statementDelete(filter, false, options.ifRev());
    }

    private DeleteResult statementDelete(Filter filter, boolean one, String ifRev) {
        if (ifRev != null) {
            throw new IllegalArgumentException("ifRev needs a Filters.id filter");
        }
        Ast.ParamSink params = Ast.ParamSink.of("f");
        return new DeleteResult(db.executeWrite(Statements.delete(name, filter, one, params),
                params.params(), ctx));
    }

    // ------------------------------------------------------------------ bulk

    /**
     * Runs by-id operations in one request ({@code DocumentService.BulkWrite}), ordered.
     *
     * @param operations the operations
     * @return the counts and the failed operations
     * @throws RustegonException if the call fails (inside a transaction, any failed operation
     *     fails the call and undoes the whole bulk)
     */
    public BulkWriteResult bulkWrite(List<BulkOperation<T>> operations) {
        return bulkWrite(operations, BulkWriteOptions.defaults());
    }

    /**
     * Runs by-id operations in one request. Outside a transaction the atomicity follows
     * {@link BulkWriteOptions#atomic()} (transactions.md §6): with {@code AUTO} failed operations
     * are reported in the result and rolled back alone while the others commit, {@code ATOMIC}
     * fails the call on any failure, {@code NON_ATOMIC} commits chunks independently;
     * {@code ordered} stops at the first failure (protocol.md §3, PD-071).
     *
     * @param operations the operations
     * @param options options
     * @return the counts and the failed operations
     * @throws RustegonException if the call fails
     */
    public BulkWriteResult bulkWrite(List<BulkOperation<T>> operations,
            BulkWriteOptions options) {
        Ast.ParamSink params = Ast.ParamSink.of("u");
        BulkWriteRequest.Builder r = BulkWriteRequest.newBuilder().setDatabase(db.name())
                .setCollection(name).setOrdered(options.ordered()).setOptions(writeOptions())
                .setChunkSize(options.chunkSize());
        // AUTO stays unset (BULK_ATOMIC_MODE_UNSPECIFIED = AUTO on the server).
        switch (options.atomic()) {
            case ATOMIC -> r.setAtomic(BulkAtomicMode.BULK_ATOMIC_MODE_ATOMIC);
            case NON_ATOMIC -> r.setAtomic(BulkAtomicMode.BULK_ATOMIC_MODE_NON_ATOMIC);
            case AUTO -> { }
        }
        for (BulkOperation<T> op : operations) {
            var b = io.rustegon.driver.internal.proto.BulkOperation.newBuilder();
            switch (op.kind) {
                case INSERT -> b.setInsert(BulkInsert.newBuilder().setDocument(document(
                        op.document)));
                case UPSERT -> b.setUpsert(BulkUpsert.newBuilder().setDocument(document(
                        op.document)));
                case REPLACE -> {
                    BulkReplace.Builder x = BulkReplace.newBuilder().setId(Ast.value(op.id))
                            .setDocument(document(op.document));
                    if (op.ifRev != null) {
                        x.setIfRev(op.ifRev);
                    }
                    b.setReplace(x);
                }
                case UPDATE -> {
                    BulkUpdate.Builder x = BulkUpdate.newBuilder().setId(Ast.value(op.id))
                            .addAllOperations(op.update.toAst(params));
                    if (op.ifRev != null) {
                        x.setIfRev(op.ifRev);
                    }
                    b.setUpdate(x);
                }
                case DELETE -> {
                    BulkDelete.Builder x = BulkDelete.newBuilder().setId(Ast.value(op.id));
                    if (op.ifRev != null) {
                        x.setIfRev(op.ifRev);
                    }
                    b.setDelete(x);
                }
                default -> throw new IllegalStateException("unknown bulk operation " + op.kind);
            }
            r.addOperations(b);
        }
        r.putAllParams(params.params());
        if (txn() != null) {
            r.setTxnId(txn());
        }
        BulkWriteResponse resp = ops().unary(DocumentServiceGrpc.getBulkWriteMethod(), r.build(),
                Operations.Kind.WRITE, ctx);
        List<BulkWriteError> errors = new ArrayList<>();
        for (var e : resp.getErrorsList()) {
            errors.add(new BulkWriteError(e.getIndex(), ErrorMapper.fromDetail(e.getError()),
                    e.getMessage()));
        }
        return new BulkWriteResult(resp.getInserted(), resp.getMatched(), resp.getModified(),
                resp.getDeleted(), errors);
    }

    // ------------------------------------------------------------------ bulk import

    /**
     * Imports documents through the bulk import fast path with the default options
     * ({@link ImportOptions#defaults()}: {@code CREATE}, server-generated ids).
     *
     * @param documents the documents, read once
     * @return the counts and the commit timestamp
     * @throws RustegonException if the import fails (nothing was imported)
     * @see #importDocuments(Iterable, ImportOptions)
     */
    public ImportResult importDocuments(Iterable<? extends T> documents) {
        return importDocuments(documents, ImportOptions.defaults());
    }

    /**
     * Imports documents through the bulk import fast path ({@code ImportService.Import},
     * FR-BLK-002, PD-328): the documents are streamed in batches of about
     * {@link ImportOptions#batchBytes()} RDoc bytes; nothing is visible until the end, then all
     * of them at once at {@link ImportResult#visibleAt()}. Any failure leaves nothing behind:
     * with {@code CREATE} the collection does not exist afterwards, with {@code REPLACE_EMPTY}
     * the empty collection is unchanged. A non-empty target is refused with RGN-1031
     * ({@code details().get("reason")} = {@code not_empty}), a duplicate {@code _id} or unique
     * key with {@link DuplicateKeyException} (RGN-1005), cluster mode with RGN-2009.
     *
     * <p>Never retried: {@code documents} is consumed while it is sent (run the call again with
     * fresh input). The handle's timeout ({@link #withTimeout}) covers the whole import, so a
     * long import needs a longer one. Not available inside a transaction.
     *
     * @param documents the documents, read once; a missing {@code _id} is generated by the
     *     server unless {@link ImportOptions#generateIds()} is off
     * @param options target, ids, validation and batch size
     * @return the counts and the commit timestamp
     * @throws RustegonException if the import fails (nothing was imported)
     * @throws IllegalStateException on a transaction handle
     */
    public ImportResult importDocuments(Iterable<? extends T> documents, ImportOptions options) {
        Objects.requireNonNull(documents, "documents");
        Objects.requireNonNull(options, "options");
        if (txn() != null) {
            throw new IllegalStateException("importDocuments cannot run inside a transaction");
        }
        ImportHeader header = ImportHeader.newBuilder().setDatabase(db.name())
                .setCollection(name)
                .setTarget(options.target() == ImportTarget.REPLACE_EMPTY
                        ? io.rustegon.driver.internal.proto.ImportTarget.IMPORT_TARGET_REPLACE_EMPTY
                        : io.rustegon.driver.internal.proto.ImportTarget.IMPORT_TARGET_CREATE)
                .setGenerateIds(options.generateIds()).setSkipValidation(options.skipValidation())
                .build();
        ImportResponse resp = ops().clientStreaming(ImportServiceGrpc.getImportMethod(),
                importRequests(header, documents.iterator(), options.batchBytes()), ctx);
        return new ImportResult(resp.getDocuments(), resp.getBytes(), new RTimestamp(
                resp.getVisibleAt().getWallNs(), resp.getVisibleAt().getLogical()));
    }

    /** The header, then batches encoded lazily: the input is never held in memory whole. */
    private Iterator<ImportRequest> importRequests(ImportHeader header,
            Iterator<? extends T> docs, int batchBytes) {
        return new Iterator<>() {
            private boolean headerSent;
            /** First document of the next batch, read while closing the previous one. */
            private ByteString pending;

            @Override
            public boolean hasNext() {
                return !headerSent || pending != null || docs.hasNext();
            }

            @Override
            public ImportRequest next() {
                if (!headerSent) {
                    headerSent = true;
                    return ImportRequest.newBuilder().setHeader(header).build();
                }
                ImportBatch.Builder batch = ImportBatch.newBuilder();
                long size = 0;
                if (pending != null) {
                    batch.addDocuments(pending);
                    size = pending.size();
                    pending = null;
                }
                while (docs.hasNext()) {
                    ByteString d = Ast.document(codec.toDocument(Objects.requireNonNull(
                            docs.next(), "document")));
                    // Close the batch before a document that would push it over; a larger
                    // document alone still goes (its own batch).
                    if (batch.getDocumentsCount() > 0 && size + d.size() > batchBytes) {
                        pending = d;
                        break;
                    }
                    batch.addDocuments(d);
                    size += d.size();
                }
                if (batch.getDocumentsCount() == 0) {
                    throw new NoSuchElementException();
                }
                return ImportRequest.newBuilder().setBatch(batch).build();
            }
        };
    }

    // ------------------------------------------------------------------ change streams

    /**
     * Watches the collection (FR-CDC-001, PD-356): its committed changes in commit order, from
     * now or after {@link ChangeStreamOptions#resumeAfter()}. Returns once the server accepted
     * the stream, so a later write is delivered. Events carry schemaless documents. Needs
     * {@code change_stream} on the collection.
     *
     * @param options the options
     * @return the stream (close it)
     * @throws RustegonException RGN-1001/1010…1012 (options, filter), RGN-1030 (collection),
     *     RGN-1032 (expired token), RGN-4002
     * @throws IllegalArgumentException on a transaction handle
     */
    public ChangeStream watch(ChangeStreamOptions options) {
        return ChangeStream.open(ops(), db.name(), name, options, ctx);
    }

    // ------------------------------------------------------------------ counters and revisions

    /**
     * The counters of a document (no I/O; data-model.md §10, PD-323).
     *
     * @param id the document's id (the document must exist when a counter is used: RGN-1030)
     * @return the counters handle
     */
    public DocumentCounters counters(Object id) {
        return new DocumentCounters(this, id);
    }

    /**
     * The revisions of a document, newest first; the current version is not a revision
     * ({@code DocumentService.ListRevisions}, data-model.md §11).
     *
     * @param id the document's id (also of a deleted document whose revisions are kept)
     * @param limit the maximum number of revisions, or {@code null} for all
     * @return the revisions
     * @throws RustegonException on failure
     */
    public List<T> listRevisions(Object id, Integer limit) {
        ListRevisionsRequest.Builder r = ListRevisionsRequest.newBuilder().setDatabase(db.name())
                .setCollection(name).setId(Ast.value(id));
        if (limit != null) {
            if (limit < 0) {
                throw new IllegalArgumentException("limit must not be negative");
            }
            r.setLimit(limit);
        }
        if (txn() != null) {
            r.setTxnId(txn());
        }
        return ops().unary(DocumentServiceGrpc.getListRevisionsMethod(), r.build(),
                Operations.Kind.READ, ctx).getRevisionsList().stream().map(this::decode).toList();
    }

    /**
     * The revision of a document that had the {@code _rev} {@code rev}
     * ({@code DocumentService.GetRevision}).
     *
     * @param id the document's id
     * @param rev the {@code _rev} the revision had (RGN-1001 if it is not a {@code _rev})
     * @return the revision, empty when there is none
     * @throws RustegonException on failure
     */
    public Optional<T> getRevision(Object id, String rev) {
        GetRevisionRequest.Builder r = GetRevisionRequest.newBuilder().setDatabase(db.name())
                .setCollection(name).setId(Ast.value(id)).setRev(nonEmptyRev(rev));
        if (txn() != null) {
            r.setTxnId(txn());
        }
        GetRevisionResponse resp = ops().unary(DocumentServiceGrpc.getGetRevisionMethod(),
                r.build(), Operations.Kind.READ, ctx);
        return resp.hasRevision() ? Optional.of(decode(resp.getRevision())) : Optional.empty();
    }

    /**
     * Writes a revision back as the new version; a deleted document is inserted again
     * ({@code DocumentService.Revert}).
     *
     * @param id the document's id
     * @param rev the {@code _rev} of the revision (RGN-1030 when there is none)
     * @return the new version and whether it was inserted
     * @throws RustegonException on failure
     */
    public RevertResult<T> revert(Object id, String rev) {
        RevertRequest.Builder r = RevertRequest.newBuilder().setDatabase(db.name())
                .setCollection(name).setId(Ast.value(id)).setRev(nonEmptyRev(rev))
                .setOptions(writeOptions());
        if (txn() != null) {
            r.setTxnId(txn());
        }
        RevertResponse resp = ops().unary(DocumentServiceGrpc.getRevertMethod(), r.build(),
                Operations.Kind.WRITE, ctx);
        return new RevertResult<>(decode(resp.getDocument()), resp.getInserted());
    }

    /**
     * The newest revision of each deleted document (the revision bin), in {@code _id} order
     * ({@code DocumentService.ListDeletedRevisions}).
     *
     * @return the revisions
     * @throws RustegonException on failure
     */
    public List<T> listDeletedRevisions() {
        ListDeletedRevisionsRequest.Builder r = ListDeletedRevisionsRequest.newBuilder()
                .setDatabase(db.name()).setCollection(name);
        if (txn() != null) {
            r.setTxnId(txn());
        }
        return ops().unary(DocumentServiceGrpc.getListDeletedRevisionsMethod(), r.build(),
                Operations.Kind.READ, ctx).getDocumentsList().stream().map(this::decode).toList();
    }

    private static String nonEmptyRev(String rev) {
        if (Objects.requireNonNull(rev, "rev").isEmpty()) {
            throw new IllegalArgumentException("rev must not be empty");
        }
        return rev;
    }

    // ------------------------------------------------------------------ indexes

    /**
     * Creates an index and waits until it is built (or its build failed).
     *
     * @param indexName the index name
     * @param keys the keys
     * @return the index, normally {@link IndexState#READY}
     * @throws RustegonException on failure (RGN-1020 when the name exists)
     */
    public IndexInfo createIndex(String indexName, IndexKeys keys) {
        return createIndex(indexName, keys, CreateIndexOptions.defaults());
    }

    /**
     * Creates an index and waits until it is built (or its build failed), at most for the
     * operation timeout.
     *
     * @param indexName the index name
     * @param keys the keys
     * @param options options (unique)
     * @return the index
     * @throws RustegonException on failure
     */
    public IndexInfo createIndex(String indexName, IndexKeys keys, CreateIndexOptions options) {
        AstCreateIndex.Builder def = AstCreateIndex.newBuilder()
                .setIndexType(options.unique() ? AstIndexType.AST_INDEX_TYPE_UNIQUE
                        : AstIndexType.AST_INDEX_TYPE_STANDARD)
                .setName(indexName).setOn(AstQualifiedName.newBuilder().setName(name));
        for (IndexKey k : keys.keys()) {
            def.addKeys(AstIndexKey.newBuilder().setPath(Ast.path(k.path()))
                    .setDescending(k.descending()));
        }
        var created = ops().unaryLocated(SchemaServiceGrpc.getCreateIndexMethod(),
                CreateIndexRequest.newBuilder().setDatabase(db.name()).setDefinition(def)
                        .build(), Operations.Kind.NONE, ctx);
        IndexInfo info = info(created.value().getIndex());
        Duration timeout = ctx.timeout() != null ? ctx.timeout()
                : ops().settings().defaultOperationTimeout();
        long deadline = System.nanoTime() + timeout.toNanos();
        IndexState state = info.state();
        while (state == IndexState.BUILDING) {
            if (System.nanoTime() - deadline > 0) {
                throw ErrorMapper.local(5006, "index " + indexName + " still building after "
                        + timeout.toMillis() + " ms", null);
            }
            Operations.sleep(INDEX_POLL_MILLIS);
            // Only the node that builds the index knows that the build failed.
            state = state(ops().unary(SchemaServiceGrpc.getIndexBuildProgressMethod(),
                    IndexBuildProgressRequest.newBuilder().setDatabase(db.name())
                            .setCollection(name).setName(indexName).build(),
                    Operations.Kind.READ, ctx.firstOn(created.node())).getState());
        }
        return new IndexInfo(info.name(), info.keys(), info.unique(), state);
    }

    /**
     * Drops an index.
     *
     * @param indexName the index name
     * @return {@code true}
     * @throws RustegonException RGN-1021 when it does not exist
     */
    public boolean dropIndex(String indexName) {
        return dropIndex(indexName, DropOptions.defaults());
    }

    /**
     * Drops an index.
     *
     * @param indexName the index name
     * @param options options (if-exists)
     * @return whether it was dropped
     * @throws RustegonException on failure
     */
    public boolean dropIndex(String indexName, DropOptions options) {
        return ops().unary(SchemaServiceGrpc.getDropIndexMethod(), DropIndexRequest.newBuilder()
                .setDatabase(db.name()).setCollection(name).setName(indexName)
                .setIfExists(options.ifExists()).build(), Operations.Kind.NONE, ctx)
                .getDropped();
    }

    /**
     * The indexes of the collection, sorted by name.
     *
     * @return the indexes
     * @throws RustegonException on failure
     */
    public List<IndexInfo> listIndexes() {
        return ops().unary(SchemaServiceGrpc.getListIndexesMethod(), ListIndexesRequest
                .newBuilder().setDatabase(db.name()).setCollection(name).build(),
                Operations.Kind.READ, ctx).getIndexesList().stream()
                .map(RustegonCollection::info)
                .sorted(Comparator.comparing(IndexInfo::name)).toList();
    }

    private static IndexInfo info(io.rustegon.driver.internal.proto.IndexInfo i) {
        List<IndexKey> keys = new ArrayList<>();
        for (AstIndexKey k : i.getDefinition().getKeysList()) {
            keys.add(new IndexKey(dotted(k.getPath()), k.getDescending()));
        }
        return new IndexInfo(i.getDefinition().getName(), keys,
                i.getDefinition().getIndexType() == AstIndexType.AST_INDEX_TYPE_UNIQUE,
                state(i.getState()));
    }

    private static String dotted(AstPath p) {
        StringBuilder s = new StringBuilder();
        for (AstSegment seg : p.getSegmentsList()) {
            if (s.length() > 0) {
                s.append('.');
            }
            s.append(seg.hasPosition() ? String.valueOf(seg.getPosition()) : seg.getField());
        }
        return s.toString();
    }

    private static IndexState state(io.rustegon.driver.internal.proto.IndexState s) {
        return switch (s) {
            case INDEX_STATE_BUILDING -> IndexState.BUILDING;
            case INDEX_STATE_READY -> IndexState.READY;
            case INDEX_STATE_FAILED -> IndexState.FAILED;
            case INDEX_STATE_HIDDEN -> IndexState.HIDDEN;
            default -> IndexState.UNKNOWN;
        };
    }

    @Override
    public String toString() {
        return "RustegonCollection[" + db.name() + "." + name + "]";
    }
}
