// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import com.google.protobuf.ByteString;
import io.grpc.StatusRuntimeException;
import io.rustegon.driver.internal.ErrorMapper;
import io.rustegon.driver.internal.proto.ChangeScope;
import io.rustegon.driver.internal.proto.ChangeStreamServiceGrpc;
import io.rustegon.driver.internal.proto.WatchRequest;
import io.rustegon.driver.internal.proto.WatchResponse;
import java.util.Objects;

/**
 * A running change stream ({@code ChangeStreamService.Watch}; data-model.md §9, FR-CDC-001,
 * PD-356): the committed changes of a collection, a database or the cluster in commit order,
 * read with {@link #next()}. Use it in try-with-resources.
 *
 * <p>The stream has no deadline and is <b>not resumed automatically</b>: after a failure (also
 * RGN-3001/3002) open a new stream with {@link ChangeStreamOptions#resumeAfter(byte[])} = the
 * last {@link #resumeToken()}. The server's resolved checkpoints are not surfaced; they only
 * advance the resume token.
 *
 * <p>One thread reads; {@link #close()} may be called from any thread and ends a waiting
 * {@link #next()}.
 */
public final class ChangeStream implements AutoCloseable {
    private final StreamCall<WatchRequest, WatchResponse> call;
    private volatile byte[] token;
    private volatile boolean closed;

    private ChangeStream(StreamCall<WatchRequest, WatchResponse> call, byte[] token) {
        this.call = call;
        this.token = token;
    }

    static ChangeStream open(Operations ops, String database, String collection,
            ChangeStreamOptions options, OpContext ctx) {
        Objects.requireNonNull(options, "options");
        if (ctx.txnId() != null) {
            throw new IllegalArgumentException("watch cannot run inside a transaction");
        }
        byte[] token = options.resumeAfter() == null ? new byte[0] : options.resumeAfter().clone();
        WatchRequest.Builder r = WatchRequest.newBuilder()
                .setScope(ChangeScope.newBuilder().setDatabase(database).setCollection(collection))
                .setFullDocument(options.fullDocument())
                .setFullDocumentBeforeChange(options.fullDocumentBeforeChange())
                .setResumeToken(ByteString.copyFrom(token));
        if (options.filter() != null) {
            r.setFilter(options.filter());
        }
        if (options.resolvedInterval() != null) {
            r.setResolvedIntervalMs(ChangeStreamOptions.millis(options.resolvedInterval()));
        }
        // Opening is idempotent (nothing was delivered yet), so it is retried like a read.
        return new ChangeStream(ops.stream(ChangeStreamServiceGrpc.getWatchMethod(), r.build(),
                true, Operations.Kind.READ, ctx), token);
    }

    /**
     * The next change, waiting as long as it takes.
     *
     * @return the event, or {@code null} when the server ended the stream
     * @throws RustegonException the failure that ended the stream (RGN-1032 for an expired
     *     token, transport errors…)
     * @throws IllegalStateException after {@link #close()}
     * @throws java.util.concurrent.CancellationException if the calling thread is interrupted
     *     (the interrupt flag stays set; the stream stays open)
     */
    public ChangeEvent next() {
        while (true) {
            WatchResponse r;
            try {
                ensureOpen();
                r = call.read();
            } catch (InterruptedException e) {
                throw ErrorMapper.cancelled("the change stream", e);
            } catch (StatusRuntimeException e) {
                // A close from another thread ends the wait with the cancellation it caused.
                ensureOpen();
                throw ErrorMapper.map(e);
            }
            if (r == null) {
                ensureOpen();
                return null;
            }
            if (r.hasEvent()) {
                ChangeEvent e = ChangeEvent.of(r.getEvent());
                token = e.resumeToken().clone();
                return e;
            }
            if (r.hasResolved()) {
                token = r.getResolved().getResumeToken().toByteArray();
            }
        }
    }

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException("the change stream is closed");
        }
    }

    /**
     * The token to resume after: that of the last event {@link #next()} returned, or of a later
     * checkpoint it passed over; before that the {@code resumeAfter} of the options, else
     * empty. No I/O.
     *
     * @return the token (a copy)
     */
    public byte[] resumeToken() {
        return token.clone();
    }

    /** Ends the stream (cancels the call). Idempotent; a later {@link #next()} fails. */
    @Override
    public void close() {
        closed = true;
        call.cancel();
    }
}
