// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.rustegon.driver.internal.ErrorMapper;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A long-running streaming call read by blocking (change streams, subscription consumers).
 *
 * <p>The blocking stubs of gRPC do not tell when the server accepted a call, and a change
 * stream must not return before that (a write made right after {@code watch} has to be
 * delivered), so the call is driven through its listener: the response headers mean
 * "accepted", a close before them is the error of the open. Messages are requested one at a
 * time, so HTTP/2 flow control holds the server back while the application does not read.
 *
 * <p>One thread reads; {@link #send}, {@link #halfClose} and {@link #cancel} may come from any
 * thread ({@link ClientCall} is not thread-safe: they share a lock, held for non-blocking
 * calls only).
 */
final class StreamCall<Q, R> {
    /** Queue marker of a stream the server ended without error. */
    private static final Object END = new Object();

    private final ClientCall<Q, R> call;
    /** Messages, then {@link #END} or the {@link StatusRuntimeException} that ended the call. */
    private final LinkedBlockingQueue<Object> inbox = new LinkedBlockingQueue<>();
    private final CompletableFuture<Void> accepted = new CompletableFuture<>();
    private final CountDownLatch ended = new CountDownLatch(1);
    private final ReentrantLock lock = new ReentrantLock();
    /** Half-closed or cancelled: nothing more can be sent. Guarded by {@link #lock}. */
    private boolean sendClosed;
    /** What ended the call, once the reader has seen it. Reader thread only. */
    private Object end;

    private StreamCall(ClientCall<Q, R> call) {
        this.call = call;
    }

    /**
     * Starts the call, sends {@code first} (and ends the requests when {@code halfClose}) and
     * waits, without deadline, until the server accepted the call.
     *
     * @throws StatusRuntimeException if the server refused the call or it failed before
     * @throws java.util.concurrent.CancellationException if the thread is interrupted
     */
    static <Q, R> StreamCall<Q, R> open(Channel channel, MethodDescriptor<Q, R> method,
            CallOptions options, Q first, boolean halfClose) {
        StreamCall<Q, R> s = new StreamCall<>(channel.newCall(method, options));
        s.call.start(s.new Listener(), new Metadata());
        s.call.request(1);
        s.call.sendMessage(first);
        if (halfClose) {
            s.call.halfClose();
            s.sendClosed = true;
        }
        try {
            s.accepted.get();
        } catch (InterruptedException e) {
            s.cancel();
            throw ErrorMapper.cancelled("the call", e);
        } catch (ExecutionException e) {
            throw (StatusRuntimeException) e.getCause();
        }
        return s;
    }

    private final class Listener extends ClientCall.Listener<R> {
        @Override
        public void onHeaders(Metadata headers) {
            accepted.complete(null);
        }

        @Override
        public void onMessage(R message) {
            inbox.add(message);
        }

        @Override
        public void onClose(Status status, Metadata trailers) {
            if (status.isOk()) {
                inbox.add(END);
                accepted.complete(null);
            } else {
                StatusRuntimeException e = status.asRuntimeException(trailers);
                inbox.add(e);
                accepted.completeExceptionally(e);
            }
            ended.countDown();
        }
    }

    /**
     * The next message, waiting as long as it takes; {@code null} once the server ended the
     * stream.
     *
     * @throws StatusRuntimeException the failure that ended the call (also after a cancel)
     */
    @SuppressWarnings("unchecked")
    R read() throws InterruptedException {
        if (end == null) {
            Object x = inbox.take();
            if (x != END && !(x instanceof StatusRuntimeException)) {
                call.request(1);
                return (R) x;
            }
            end = x;
        }
        if (end instanceof StatusRuntimeException e) {
            throw e;
        }
        return null;
    }

    /** Sends a request message; {@code false} when the call no longer takes any. */
    boolean send(Q message) {
        lock.lock();
        try {
            if (sendClosed || ended.getCount() == 0) {
                return false;
            }
            call.sendMessage(message);
            return true;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Ends the request stream and waits at most {@code timeoutMillis} for the server to end
     * the call; the messages that arrive meanwhile are dropped. {@code false} on a timeout or
     * an interrupt (the interrupt flag stays set).
     */
    boolean halfClose(long timeoutMillis) {
        lock.lock();
        try {
            if (!sendClosed) {
                sendClosed = true;
                call.halfClose();
                // The end of the call comes after every message before it: let them all in.
                call.request(Integer.MAX_VALUE);
            }
        } finally {
            lock.unlock();
        }
        try {
            return ended.await(timeoutMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** Cancels the call; idempotent. A waiting {@link #read} fails with the cancellation. */
    void cancel() {
        lock.lock();
        try {
            sendClosed = true;
            call.cancel("closed by the client", null);
        } finally {
            lock.unlock();
        }
    }
}
