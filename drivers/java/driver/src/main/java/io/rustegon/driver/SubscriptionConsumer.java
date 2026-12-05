// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import io.grpc.StatusRuntimeException;
import io.rustegon.driver.internal.ErrorMapper;
import io.rustegon.driver.internal.proto.ChangeStreamServiceGrpc;
import io.rustegon.driver.internal.proto.ConsumeAck;
import io.rustegon.driver.internal.proto.ConsumeRequest;
import io.rustegon.driver.internal.proto.ConsumeResponse;
import io.rustegon.driver.internal.proto.ConsumeStart;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A worker attached to a data subscription ({@code ChangeStreamService.Consume}; data-model.md
 * §9, FR-CDC-005, PD-356), obtained from {@link RustegonClient#consume(String)}: read a batch
 * with {@link #next()}, process it, {@link #ack(ChangeBatch)} it. An acknowledged batch is
 * never delivered again; an unacknowledged one is delivered again (to this or another consumer)
 * after the acknowledgement timeout or when its consumer closes. Use it in try-with-resources.
 *
 * <p>The call has no deadline and is not re-attached automatically after a failure. One thread
 * reads and acknowledges; {@link #close()} may be called from any thread.
 */
public final class SubscriptionConsumer implements AutoCloseable {
    /** Longest wait of {@link #close()} for the server to end the call. */
    private static final long CLOSE_TIMEOUT_MILLIS = 5000;

    private final StreamCall<ConsumeRequest, ConsumeResponse> call;
    private final AtomicBoolean closed = new AtomicBoolean();

    private SubscriptionConsumer(StreamCall<ConsumeRequest, ConsumeResponse> call) {
        this.call = call;
    }

    static SubscriptionConsumer open(Operations ops, String name) {
        // Never retried alone: each attempt attaches a worker.
        return new SubscriptionConsumer(ops.stream(ChangeStreamServiceGrpc.getConsumeMethod(),
                ConsumeRequest.newBuilder().setStart(ConsumeStart.newBuilder().setName(name))
                        .build(), false, Operations.Kind.NONE, OpContext.NONE));
    }

    /**
     * The next batch, waiting as long as it takes.
     *
     * @return the batch, or {@code null} when the server ended the stream
     * @throws RustegonException the failure that ended the stream
     * @throws IllegalStateException after {@link #close()}
     * @throws java.util.concurrent.CancellationException if the calling thread is interrupted
     *     (the interrupt flag stays set; the consumer stays attached)
     */
    public ChangeBatch next() {
        ConsumeResponse r;
        try {
            ensureOpen();
            r = call.read();
        } catch (InterruptedException e) {
            throw ErrorMapper.cancelled("the subscription consumer", e);
        } catch (StatusRuntimeException e) {
            // A close from another thread ends the wait with the cancellation it caused.
            ensureOpen();
            throw ErrorMapper.map(e);
        }
        ensureOpen();
        return r == null ? null : new ChangeBatch(r.getBatchId(),
                r.getEventsList().stream().map(ChangeEvent::of).toList());
    }

    /**
     * Acknowledges {@code batch}: it is never delivered again. The acknowledgement is sent in
     * order on the call without waiting for the server; a failure of the call shows on the next
     * {@link #next()}.
     *
     * @param batch the batch
     * @throws IllegalStateException after {@link #close()} or once the call ended
     */
    public void ack(ChangeBatch batch) {
        ensureOpen();
        if (!call.send(ConsumeRequest.newBuilder().setAck(ConsumeAck.newBuilder()
                .setBatchId(batch.id())).build())) {
            throw new IllegalStateException("the subscription consumer is closed");
        }
    }

    private void ensureOpen() {
        if (closed.get()) {
            throw new IllegalStateException("the subscription consumer is closed");
        }
    }

    /**
     * Detaches the worker. Idempotent. The request stream is ended and the server's end of the
     * call awaited (at most 5 s), so every acknowledgement sent before is applied; batches that
     * arrive meanwhile are dropped (unacknowledged: delivered again). A later {@link #next()} or
     * {@link #ack(ChangeBatch)} fails.
     */
    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            call.halfClose(CLOSE_TIMEOUT_MILLIS);
            call.cancel();
        }
    }
}
