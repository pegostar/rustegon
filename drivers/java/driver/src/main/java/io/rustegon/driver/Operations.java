// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.Deadline;
import io.grpc.MethodDescriptor;
import io.grpc.StatusException;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.BlockingClientCall;
import io.grpc.stub.ClientCalls;
import io.rustegon.driver.internal.ChannelPool;
import io.rustegon.driver.internal.ErrorMapper;
import io.rustegon.driver.internal.RequestInterceptor;
import io.rustegon.driver.internal.UuidV7;
import io.rustegon.driver.internal.proto.AuthServiceGrpc;
import io.rustegon.driver.internal.proto.ExecuteRequest;
import io.rustegon.driver.internal.proto.ExecuteResponse;
import io.rustegon.driver.internal.proto.GetServerInfoRequest;
import io.rustegon.driver.internal.proto.LogoutRequest;
import io.rustegon.driver.internal.proto.QueryServiceGrpc;
import io.rustegon.driver.internal.proto.ReadConsistencyLevel;
import io.rustegon.driver.internal.proto.ResultBatch;
import io.rustegon.driver.internal.proto.SessionServiceGrpc;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Runs the client's calls: channel selection (with the connect timeout, PD-081), the session's
 * authorization, request metadata, error mapping and the retry policy of
 * {@code drivers/conformance/retry.yaml} (dotnet-driver.md §8, java-driver.md §6):
 *
 * <ul>
 *   <li>R1: a failure is retried only when its {@code ErrorDetail.retryable} (or the transport
 *       fallback) says so, at most {@code maxRetries} times, after a full-jitter backoff
 *       (base {@value #BACKOFF_BASE_MS} ms, ×2, cap {@value #BACKOFF_CAP_MS} ms) that is at least
 *       the server's {@code retry_after_ms};
 *   <li>R2: reads when {@code retryReads}, writes when {@code retryWrites} — every attempt reuses
 *       the first attempt's {@code rgn-request-id}, so the server deduplicates them — and nothing
 *       inside a transaction (the transaction is the unit of retry, {@code withTransaction});
 *   <li>R3: a stream that already delivered a batch, and {@code NONE} calls (GetMore, cursor and
 *       transaction control, DDL), are never retried;
 *   <li>R4: the caller's own deadline maps to RGN-5006 with {@code retryable = false};
 *   <li>R8: the timeout is one deadline for the whole operation, every attempt and backoff
 *       included; no retry once the backoff would pass it (PD-097, PD-101);
 *   <li>R5: RGN-4005 on a session token re-authenticates and resends once, outside the budget;
 *   <li>R9 (DEC-066): a node that cannot be reached is left aside and the call goes on at once to
 *       another, outside the budget; a retry prefers another node, except of a write that may
 *       have been applied, which only its own node can tell; a transaction and a cursor stay on
 *       the node that opened them ({@link OpContext#node()});
 *   <li>R10 (DEC-067): once a minute, after a call that succeeded, the nodes the cluster
 *       announces are added to the known ones.
 * </ul>
 *
 * <p>Blocking and virtual-thread friendly: no monitor is held across a call or a backoff sleep.
 * The heartbeat scheduler of transactions is created on first use and guarded by a
 * {@link ReentrantLock}.
 */
final class Operations {
    /** Full-jitter backoff base (retry.yaml {@code defaults.backoff}). */
    static final long BACKOFF_BASE_MS = 10;
    /** Backoff cap. */
    static final long BACKOFF_CAP_MS = 1000;
    private static final Logger LOG = LoggerFactory.getLogger(Operations.class);
    /** Deadline of the best-effort {@code Logout} at close. */
    private static final long LOGOUT_TIMEOUT_SECONDS = 2;
    /** Topology discovery (R10): how often, and how long a call may wait for it. */
    private static final long DISCOVERY_PERIOD_NANOS = TimeUnit.SECONDS.toNanos(60);
    private static final Duration DISCOVERY_TIMEOUT = Duration.ofSeconds(5);
    private static final int UNAVAILABLE = 3002;
    private static final int NODE_DRAINING = 3004;
    private static final int COMMIT_OUTCOME_UNKNOWN = 2006;

    /** How an operation may be retried (rule R2/R3). */
    enum Kind {
        /** Retried when {@code retryReads}. */
        READ,
        /** Retried when {@code retryWrites} (same request id on every attempt). */
        WRITE,
        /** Never retried. */
        NONE
    }

    /** One attempt of a call on a chosen channel. */
    @FunctionalInterface
    interface Attempt<T> {
        T run(Channel channel, CallOptions options, AtomicBoolean delivered);
    }

    /** A result and the node that gave it: what the call opened there lives there (R9). */
    record Located<T>(T value, ChannelPool.Node node) {}

    private final RustegonClientSettings settings;
    private final ChannelPool pool;
    private final SessionAuth auth;
    private final AtomicBoolean closed = new AtomicBoolean();
    /** {@link System#nanoTime()} of the next topology discovery. */
    private final AtomicLong discoveryDue = new AtomicLong(System.nanoTime());
    private final ReentrantLock schedulerLock = new ReentrantLock();
    /** Guarded by {@link #schedulerLock}. */
    private ScheduledExecutorService scheduler;

    Operations(RustegonClientSettings settings, ChannelPool pool, SessionAuth auth) {
        this.settings = settings;
        this.pool = pool;
        this.auth = auth;
    }

    RustegonClientSettings settings() {
        return settings;
    }

    SessionAuth auth() {
        return auth;
    }

    /** A unary call. */
    <Q, R> R unary(MethodDescriptor<Q, R> method, Q request, Kind kind, OpContext ctx) {
        return unaryLocated(method, request, kind, ctx).value();
    }

    /** {@link #unary}, also returning the node that answered. */
    <Q, R> Located<R> unaryLocated(MethodDescriptor<Q, R> method, Q request, Kind kind,
            OpContext ctx) {
        return run(kind, ctx, false,
                (ch, opts, delivered) -> ClientCalls.blockingUnaryCall(ch, method, opts, request));
    }

    /**
     * {@code TransactionService.Commit} (never retried). A failure without {@code ErrorDetail}
     * after the request was handed to the transport (connection reset, node killed, deadline)
     * may hide a commit that took effect, exactly like a coordinator dying before its ack
     * (transaction-management.md §7: RGN-2006), so it is reported as RGN-2006 and
     * resolved through {@code Status}, never by re-running (PD-122). Failures before the call
     * (connect timeout, login) and server errors keep their own codes.
     */
    <Q, R> R commit(MethodDescriptor<Q, R> method, Q request, OpContext ctx) {
        return run(Kind.NONE, ctx, false, (ch, opts, delivered) -> {
            try {
                return ClientCalls.blockingUnaryCall(ch, method, opts, request);
            } catch (StatusRuntimeException e) {
                if (ErrorMapper.isCallerCancellation(e)
                        || ErrorMapper.errorDetail(e.getTrailers()).isPresent()) {
                    throw e;
                }
                throw ErrorMapper.local(COMMIT_OUTCOME_UNKNOWN, "commit failed in transport ("
                        + e.getStatus().getCode() + "); its outcome is unknown", e);
            }
        }).value();
    }

    /** {@code AdminService.ChangePassword}: allowed while a password change is pending. */
    <Q, R> R passwordChange(MethodDescriptor<Q, R> method, Q request) {
        return run(Kind.NONE, OpContext.NONE, true, (ch, opts, delivered) ->
                ClientCalls.blockingUnaryCall(ch, method, opts, request)).value();
    }

    /**
     * {@code QueryService.Execute}, read to the end of the stream (the driver asks for one batch
     * with {@code max_batches}, the rest comes through GetMore from the same node).
     */
    Located<List<ResultBatch>> execute(ExecuteRequest request, Kind kind, OpContext ctx) {
        return run(kind, ctx, false, (ch, opts, delivered) -> {
            List<ResultBatch> batches = new ArrayList<>();
            Iterator<ExecuteResponse> it = ClientCalls.blockingServerStreamingCall(ch,
                    QueryServiceGrpc.getExecuteMethod(), opts, request);
            while (it.hasNext()) {
                batches.add(it.next().getBatch());
                delivered.set(true);
            }
            return batches;
        });
    }

    /**
     * A client-streaming call ({@code ImportService.Import}, FR-BLK-002), never retried: the
     * requests are consumed as they are sent. Writes block while HTTP/2 flow control holds them
     * back, so {@code requests} is pulled no faster than the server reads.
     */
    <Q, R> R clientStreaming(MethodDescriptor<Q, R> method, Iterator<Q> requests,
            OpContext ctx) {
        AtomicBoolean started = new AtomicBoolean();
        // The request no call has taken yet: a node that cannot be reached takes none, and the
        // next one gets it (R9).
        AtomicReference<Q> unsent = new AtomicReference<>();
        return run(Kind.NONE, ctx, false, (ch, opts, delivered) -> {
            // Only R5 (a fresh login after RGN-4005) runs a second attempt; the input is already
            // partly consumed then, and the refused import left nothing, so report the expiry.
            if (started.get()) {
                throw ErrorMapper.local(4005, "the session expired during a streaming call; "
                        + "its input is consumed and nothing was applied", null);
            }
            BlockingClientCall<Q, R> call = ClientCalls.blockingClientStreamingCall(ch, method,
                    opts);
            try {
                while (unsent.get() != null || requests.hasNext()) {
                    if (unsent.get() == null) {
                        unsent.set(requests.next());
                    }
                    // false: the server closed the call early; read() reports its status.
                    if (!call.write(unsent.get())) {
                        break;
                    }
                    started.set(true);
                    unsent.set(null);
                }
                call.halfClose();
                return call.read();
            } catch (StatusException e) {
                throw e.getStatus().asRuntimeException(e.getTrailers());
            } catch (InterruptedException e) {
                call.cancel("interrupted", e);
                throw ErrorMapper.cancelled("the call", e);
            } catch (RuntimeException e) {
                // An encoding failure of the input: cancelling makes the server drop everything.
                call.cancel("client failure", e);
                throw e;
            }
        }).value();
    }

    /**
     * Opens a call that runs until it is closed (a change stream, a subscription consumer):
     * authorization, session headers and retries of the opening as for any call, but no
     * deadline on the call itself. Returns once the server accepted it.
     */
    <Q, R> StreamCall<Q, R> stream(MethodDescriptor<Q, R> method, Q first, boolean halfClose,
            Kind kind, OpContext ctx) {
        return run(kind, ctx, false, (ch, opts, delivered) -> StreamCall.open(ch, method,
                opts.withDeadline(null).withOption(RequestInterceptor.NO_DEADLINE, true), first,
                halfClose)).value();
    }

    private <T> Located<T> run(Kind kind, OpContext ctx, boolean passwordChangeCall,
            Attempt<T> attempt) {
        Located<T> result = runRetrying(kind, ctx, passwordChangeCall, attempt);
        // After a password change the client still holds the old password, and the server may have
        // ended the session: a call now could log in with it and fail.
        if (settings.discoverTopology() && !passwordChangeCall) {
            discover();
        }
        return result;
    }

    /**
     * Asks a node for the addresses the cluster announces, when it is time to (R10). Not a
     * background task: that would need a thread that outlives the calls, for one short call a
     * minute. A failure is not the caller's business: its own call succeeded.
     */
    private void discover() {
        long now = System.nanoTime();
        long due = discoveryDue.get();
        // The winner of the exchange does it, the other calls go on. The period is much longer
        // than the timeout, so two discoveries never overlap.
        if (now - due < 0 || !discoveryDue.compareAndSet(due, now + DISCOVERY_PERIOD_NANOS)) {
            return;
        }
        try {
            announced(runRetrying(Kind.NONE, OpContext.NONE.withTimeout(DISCOVERY_TIMEOUT), false,
                    (ch, opts, delivered) -> ClientCalls.blockingUnaryCall(ch,
                            SessionServiceGrpc.getGetServerInfoMethod(), opts,
                            GetServerInfoRequest.getDefaultInstance()))
                    .value().getNodeAddressesList());
        } catch (RuntimeException e) {
            // An interrupt too: the flag stays set for the caller.
            LOG.debug("topology discovery failed: {}", e.getMessage());
        }
    }

    /** Uses the announced nodes; an empty answer changes nothing, what is no address is skipped. */
    void announced(List<String> addresses) {
        if (addresses.isEmpty()) {
            return;
        }
        List<String> valid = new ArrayList<>();
        for (String a : addresses) {
            try {
                valid.add(ConnectionString.endpoint(a));
            } catch (IllegalArgumentException e) {
                LOG.debug("announced node ignored: {}", e.getMessage());
            }
        }
        pool.announced(valid);
    }

    private <T> Located<T> runRetrying(Kind kind, OpContext ctx, boolean passwordChangeCall,
            Attempt<T> attempt) {
        ensureOpen();
        if (ctx.session() != null) {
            ctx.session().ensureOpen();
        }
        UUID requestId = UuidV7.next();
        Duration timeout = ctx.timeout() != null ? ctx.timeout()
                : settings.defaultOperationTimeout();
        // R8: one deadline for every attempt and backoff of the operation.
        Deadline deadline = Deadline.after(timeout.toNanos(), TimeUnit.NANOSECONDS);
        boolean reauthenticated = false;
        int retries = 0;
        ChannelPool.Node only = ctx.node();
        // Nodes that could not be reached since the last attempt that got through.
        List<ChannelPool.Node> unreached = new ArrayList<>();
        // The first failure of a write that may have been applied: only its node can tell (R9).
        RustegonException unknown = null;
        // The last attempt that got through and failed.
        ChannelPool.Lease last = null;
        while (true) {
            AtomicBoolean delivered = new AtomicBoolean();
            String authorization = null;
            RustegonException failure;
            // Whether the request itself, not only the login before it, was handed to gRPC.
            boolean called = false;
            boolean detailed = false;
            // After a failure to connect or an expired session any channel but the failed one will
            // do; after a retryable failure another node is better (R9).
            ChannelPool.Lease lease = pool.acquire(only, unreached, last,
                    only != null || retries == 0);
            ChannelPool.Node node = lease.node();
            try (lease) {
                lease.awaitConnection(atMost(settings.connectTimeout(), deadline));
                Channel ch = lease.channel();
                authorization = auth.authorization(ch, passwordChangeCall,
                        atMost(settings.defaultOperationTimeout(), deadline));
                CallOptions opts = CallOptions.DEFAULT
                        .withOption(RequestInterceptor.REQUEST_ID, requestId)
                        .withDeadline(deadline);
                if (authorization != null) {
                    opts = opts.withOption(RequestInterceptor.AUTHORIZATION, authorization);
                }
                if (ctx.session() != null && ctx.session().tokenRef() != null) {
                    opts = opts.withOption(RequestInterceptor.CAUSALITY_TOKEN,
                            ctx.session().tokenRef());
                }
                called = true;
                T value = attempt.run(ch, opts, delivered);
                node.reached();
                return new Located<>(value, node);
            } catch (StatusRuntimeException e) {
                if (ErrorMapper.isCallerCancellation(e)) {
                    throw ErrorMapper.cancelled("the call", e);
                }
                detailed = ErrorMapper.errorDetail(e.getTrailers()).isPresent();
                failure = ErrorMapper.map(e);
            } catch (RustegonException e) {
                // Connect timeout or a failed handshake: classified like any other failure.
                failure = e;
            }
            if (delivered.get()) {
                throw failure;
            }
            if (neverConnected(lease, failure)) {
                LOG.debug("node {} cannot be reached: {}", node, failure.getMessage());
                // A wait that the operation's deadline cut short says nothing about the node.
                boolean expired = deadline.isExpired();
                if (!expired) {
                    node.eject();
                }
                if (unknown == null) {
                    unreached.add(node);
                    if (!ctx.pinned() && !expired && pool.others(unreached)) {
                        // Nothing was sent: not a retry, whatever the operation.
                        only = null;
                        continue;
                    }
                    unreached.clear();
                } else if (pool.nodes().size() > 1) {
                    // The only node that knew whether the write was applied is gone. With one
                    // known node the usual retries go on, on that node.
                    throw unknown;
                }
            } else if (failure.code() == NODE_DRAINING) {
                node.eject();
            } else if (lease.streamOpened()) {
                node.reached();
            }
            last = lease;
            if (failure.code() == 4005 && !reauthenticated && authorization != null
                    && auth.usesSession()) {
                // R5: the session token expired; one fresh login, not counted as a retry.
                LOG.debug("session expired; re-authenticating");
                reauthenticated = true;
                auth.invalidate(authorization);
                continue;
            }
            if (!failure.isRetryable() || retries >= settings.maxRetries()
                    || !retryAllowed(kind, ctx)) {
                throw failure;
            }
            retries++;
            long backoff = backoffMillis(retries, failure.retryAfter().orElse(null));
            if (deadline.timeRemaining(TimeUnit.MILLISECONDS) <= backoff) {
                throw failure;
            }
            if (kind == Kind.WRITE && called && lease.streamOpened()
                    && (!detailed || (failure.code() == UNAVAILABLE
                                    && !"not_run".equals(failure.details().get("reason")))
                            || failure.code() == COMMIT_OUTCOME_UNKNOWN)) {
                // The answer was lost, or the server itself does not know. RGN-3002 "not_run"
                // surely did not run (DEC-076).
                only = node;
                unknown = unknown == null ? failure : unknown;
            }
            sleep(backoff);
        }
    }

    /**
     * Whether the attempt failed because no connection could be opened, so that nothing was sent
     * (R9): RGN-3002, or the RGN-2006 {@link #commit} makes of it, without a stream of the call.
     */
    private static boolean neverConnected(ChannelPool.Lease lease, RustegonException failure) {
        return !lease.streamOpened()
                && (failure.code() == UNAVAILABLE || failure.code() == COMMIT_OUTCOME_UNKNOWN);
    }

    /** The shorter of {@code limit} and what is left until {@code deadline} (R8). */
    private static Duration atMost(Duration limit, Deadline deadline) {
        Duration left = Duration.ofNanos(Math.max(0, deadline.timeRemaining(
                TimeUnit.NANOSECONDS)));
        return left.compareTo(limit) < 0 ? left : limit;
    }

    private boolean retryAllowed(Kind kind, OpContext ctx) {
        if (ctx.txnId() != null) {
            return false;
        }
        return switch (kind) {
            case READ -> settings.retryReads();
            case WRITE -> settings.retryWrites();
            case NONE -> false;
        };
    }

    /**
     * Full-jitter backoff of the {@code n}-th retry (1-based): uniform in
     * [0, min(cap, base·2^(n−1))], and at least {@code retryAfter} when the server asked for it.
     */
    static long backoffMillis(int n, Duration retryAfter) {
        long ceiling = n > 8 ? BACKOFF_CAP_MS
                : Math.min(BACKOFF_CAP_MS, BACKOFF_BASE_MS << (n - 1));
        long wait = ThreadLocalRandom.current().nextLong(ceiling + 1);
        return retryAfter == null ? wait : Math.max(wait, retryAfter.toMillis());
    }

    /** Sleeps; an interrupt becomes the caller's cancellation (errors-map.yaml). */
    static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            throw ErrorMapper.cancelled("the retry backoff", e);
        }
    }

    void ensureOpen() {
        if (closed.get()) {
            throw new IllegalStateException("the client is closed");
        }
    }

    /** Proto read consistency of a call outside a transaction, {@code null} for the default. */
    io.rustegon.driver.internal.proto.ReadConsistency readConsistency(OpContext ctx) {
        ReadConsistency level = ctx.readConsistency() != null ? ctx.readConsistency()
                : settings.readConsistency().orElse(null);
        if (level == null || ctx.txnId() != null) {
            return null;
        }
        Duration staleness = ctx.readConsistency() != null ? ctx.maxStaleness()
                : settings.maxStaleness().orElse(null);
        ReadConsistency proto = level.level();
        var b = io.rustegon.driver.internal.proto.ReadConsistency.newBuilder()
                .setLevel(ReadConsistencyLevel.valueOf("READ_CONSISTENCY_LEVEL_" + proto.name()));
        if (staleness != null
                && (proto == ReadConsistency.FOLLOWER || proto == ReadConsistency.BOUNDED_STALENESS)) {
            b.setMaxStalenessMs((int) Math.min(Integer.MAX_VALUE, staleness.toMillis()));
        }
        if (proto == ReadConsistency.SNAPSHOT && ctx.session() != null) {
            ctx.session().causalityToken().ifPresent(b::setAt);
        }
        return b.build();
    }

    /** Proto write concern of a write outside a transaction ({@code UNSPECIFIED} = default). */
    io.rustegon.driver.internal.proto.WriteConcern writeConcern(OpContext ctx) {
        WriteConcern wc = ctx.writeConcern() != null ? ctx.writeConcern()
                : settings.writeConcern().orElse(
                        settings.readConsistency().map(ReadConsistency::aliasConcern).orElse(null));
        return wc == null || ctx.txnId() != null
                ? io.rustegon.driver.internal.proto.WriteConcern.WRITE_CONCERN_UNSPECIFIED
                : io.rustegon.driver.internal.proto.WriteConcern.valueOf(
                        "WRITE_CONCERN_" + wc.name());
    }

    /** Schedules {@code task} every {@code periodMillis} on the client's heartbeat thread. */
    ScheduledFuture<?> every(long periodMillis, Runnable task) {
        schedulerLock.lock();
        try {
            ensureOpen();
            if (scheduler == null) {
                scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
                    Thread t = new Thread(r, "rustegon-txn-heartbeat");
                    t.setDaemon(true);
                    return t;
                });
            }
            return scheduler.scheduleAtFixedRate(task, periodMillis, periodMillis,
                    TimeUnit.MILLISECONDS);
        } finally {
            schedulerLock.unlock();
        }
    }

    /**
     * Ends the session (best-effort {@code Logout}) and closes the connections; idempotent.
     */
    void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        schedulerLock.lock();
        try {
            if (scheduler != null) {
                scheduler.shutdownNow();
            }
        } finally {
            schedulerLock.unlock();
        }
        String authorization = auth.current();
        if (authorization != null && auth.usesSession()) {
            try {
                AuthServiceGrpc.newBlockingStub(pool.next())
                        .withOption(RequestInterceptor.AUTHORIZATION, authorization)
                        .withDeadlineAfter(LOGOUT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                        .logout(LogoutRequest.getDefaultInstance());
            } catch (StatusRuntimeException e) {
                // The session expires on its own; a failed logout must not fail the shutdown.
                LOG.debug("logout at close failed: {}", e.getStatus().getCode());
            }
        }
        pool.close();
    }
}
