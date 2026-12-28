// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver.internal;

import io.grpc.Attributes;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ChannelCredentials;
import io.grpc.ClientCall;
import io.grpc.ClientInterceptor;
import io.grpc.ClientInterceptors;
import io.grpc.ClientStreamTracer;
import io.grpc.ConnectivityState;
import io.grpc.Grpc;
import io.grpc.InsecureChannelCredentials;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.TlsChannelCredentials;
import io.rustegon.driver.TlsSettings;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import java.util.function.Predicate;
import javax.net.ssl.KeyManager;

/**
 * The client's gRPC channels: {@code connectionsPerEndpoint} channels per endpoint, each one
 * HTTP/2 connection (java-driver.md §2 refers to dotnet-driver.md §3; protocol.md §5.3).
 *
 * <p>Transport: the channel is built through the transport-neutral
 * {@link Grpc#newChannelBuilderForAddress} with {@link TlsChannelCredentials}, which selects
 * grpc-netty-shaded (a runtime dependency) without the driver compiling against its shaded
 * classes: the shaded jar carries the module descriptor of its embedded tcnative library, so its
 * packages cannot be required from a named module. TLS: the JDK provider with its default
 * protocols, TLS 1.3 preferred (the node offers only 1.3 by default, FR-TLS-001); trust is the
 * configured CA, a trust manager, or the JDK trust store, and the server name is verified. HTTP/2
 * keepalive ping every {@value #KEEPALIVE_SECONDS} s with a {@value #KEEPALIVE_TIMEOUT_SECONDS}
 * s timeout; gRPC reconnects automatically.
 *
 * <p><b>Node selection (retry.yaml R9, DEC-066).</b> {@link #acquire} takes the less loaded of two
 * random channels (power of two choices on in-flight calls), leaving aside for 5-60 s the nodes
 * that could not be reached. The nodes are the endpoints of the settings and those the cluster
 * announces ({@link #announced}, R10).
 *
 * <p><b>Connect timeout (PD-081 option (a)).</b> The transport-neutral builder cannot set the TCP
 * connect timeout without the shaded Netty API, so {@link Lease#awaitConnection} enforces it per
 * call:
 * a channel that is not yet connected is asked to connect and waited for at most the connect
 * timeout; a channel still connecting then fails the call with RGN-3002 (retryable), while a
 * channel in transient failure is handed out at once so that the call fails fast as before.
 * Thread-safe.
 */
public final class ChannelPool implements AutoCloseable {
    /** protocol.md §5.3: keepalive ping interval. */
    static final long KEEPALIVE_SECONDS = 30;
    /** protocol.md §5.3: keepalive ping timeout. */
    static final long KEEPALIVE_TIMEOUT_SECONDS = 10;
    /** Inbound limit: 16 MiB documents plus batch framing; bulk payloads are ≤ 48 MiB. */
    static final int MAX_INBOUND_MESSAGE_BYTES = 64 * 1024 * 1024;
    /** Grace period of a graceful shutdown before in-flight calls are cancelled. */
    private static final long SHUTDOWN_GRACE_SECONDS = 5;

    /** How long a node that cannot be reached is left aside: doubled at each failure in a row. */
    private static final long EJECT_BASE_NANOS = TimeUnit.SECONDS.toNanos(5);
    private static final long EJECT_CAP_NANOS = TimeUnit.SECONDS.toNanos(60);

    private final Function<String, Node> connector;
    private final List<Node> seeds;
    /** The nodes that get calls: the endpoints of the settings, then the discovered ones. */
    private volatile List<Node> nodes;
    private final ReentrantLock lock = new ReentrantLock();
    /**
     * Every node ever used, by address; guarded by {@link #lock}. A node no longer announced
     * keeps its channels until the pool closes: transactions and cursors may still need them, a
     * later answer may announce it again, and gRPC drops the connection of an idle channel.
     */
    private final Map<String, Node> known = new HashMap<>();
    /** Guarded by {@link #lock}. */
    private boolean closed;

    private ChannelPool(List<String> endpoints, Function<String, Node> connector) {
        this.connector = connector;
        List<Node> list = new ArrayList<>();
        for (String e : new LinkedHashSet<>(endpoints)) {
            list.add(known.computeIfAbsent(e, connector));
        }
        this.seeds = List.copyOf(list);
        this.nodes = seeds;
    }

    /** Failures in a row to reach a node and, when there are any, the end of its ejection. */
    private record Health(int failures, long until) {
        static final Health GOOD = new Health(0, 0);

        boolean ejected(long now) {
            return failures > 0 && until - now > 0;
        }
    }

    /** One endpoint: its channels and whether it can be reached. Thread-safe. */
    public static final class Node {
        private final String address;
        private final List<Slot> slots = new ArrayList<>();
        private final AtomicReference<Health> health = new AtomicReference<>(Health.GOOD);

        private Node(String address) {
            this.address = address;
        }

        /**
         * The endpoint of this node.
         *
         * @return {@code host:port}
         */
        public String address() {
            return address;
        }

        /** Leaves the node aside for 5 s, doubled at each failure in a row up to 60 s (R9). */
        public void eject() {
            eject(System.nanoTime());
        }

        void eject(long now) {
            // The calls in flight when a node dies fail together: they count as one failure.
            health.updateAndGet(h -> h.ejected(now) ? h : new Health(h.failures() + 1,
                    now + Math.min(EJECT_CAP_NANOS,
                            EJECT_BASE_NANOS << Math.min(h.failures(), 4))));
        }

        boolean ejected(long now) {
            return health.get().ejected(now);
        }

        /** The node was reached: its failures are forgotten. */
        public void reached() {
            // Every successful call comes here: no write to the shared field unless needed.
            if (health.get() != Health.GOOD) {
                health.set(Health.GOOD);
            }
        }

        @Override
        public String toString() {
            return address;
        }
    }

    /** One channel of a node and the calls in flight on it. */
    private record Slot(Node node, ManagedChannel managed, Channel channel,
            AtomicInteger inFlight) {}

    /** A channel in use by one attempt of a call; {@link #close()} it when the attempt ends. */
    public static final class Lease implements AutoCloseable {
        private final Slot slot;
        private volatile boolean streamOpened;

        private Lease(Slot slot) {
            this.slot = slot;
            slot.inFlight().incrementAndGet();
        }

        /**
         * The node of the channel.
         *
         * @return the node
         */
        public Node node() {
            return slot.node();
        }

        /**
         * Waits until the channel is connected, or known not to be (PD-081, class comment).
         *
         * @param timeout the longest wait for a connection
         * @throws io.rustegon.driver.UnavailableException (RGN-3002) if the channel is still
         *     connecting after the timeout
         * @throws java.util.concurrent.CancellationException if the thread is interrupted
         */
        public void awaitConnection(Duration timeout) {
            ChannelPool.awaitConnection(slot.managed(), timeout);
        }

        /**
         * The channel, with the request interceptor applied.
         *
         * @return the channel
         */
        public Channel channel() {
            return ClientInterceptors.intercept(slot.channel(), new ClientInterceptor() {
                @Override
                public <Q, R> ClientCall<Q, R> interceptCall(MethodDescriptor<Q, R> method,
                        CallOptions options, Channel next) {
                    streamOpened = false;
                    return next.newCall(method, options.withStreamTracerFactory(tracers));
                }
            });
        }

        /**
         * Whether the last call on {@link #channel()} got a stream on an open connection. If
         * not, nothing of it was sent. gRPC gives both failures the same status (UNAVAILABLE), but
         * creates a stream only on a connected transport and reports it to the call's tracers
         * before writing anything, so a {@code false} is certain and a {@code true} means that the
         * request may have been sent.
         *
         * @return the flag
         */
        public boolean streamOpened() {
            return streamOpened;
        }

        private final ClientStreamTracer.Factory tracers = new ClientStreamTracer.Factory() {
            @Override
            public ClientStreamTracer newClientStreamTracer(ClientStreamTracer.StreamInfo info,
                    Metadata headers) {
                return new ClientStreamTracer() {
                    @Override
                    public void streamCreated(Attributes transport, Metadata h) {
                        streamOpened = true;
                    }
                };
            }
        };

        @Override
        public void close() {
            slot.inFlight().decrementAndGet();
        }
    }

    /**
     * Opens the channels (connections are established lazily by gRPC on first use).
     *
     * @param endpoints {@code host:port} entries ({@code [v6]:port} for IPv6)
     * @param tls TLS settings
     * @param perEndpoint channels per endpoint
     * @param interceptor request metadata interceptor
     * @param userAgent value of the HTTP/2 user agent
     * @param clientKeyManager key manager of an X.509 credential, or {@code null}
     * @return the pool
     * @throws IllegalArgumentException if a TLS file cannot be read
     */
    public static ChannelPool open(List<String> endpoints, TlsSettings tls, int perEndpoint,
            RequestInterceptor interceptor, String userAgent, KeyManager clientKeyManager) {
        ChannelCredentials credentials = tls.enabled() ? credentials(tls, clientKeyManager)
                : InsecureChannelCredentials.create();
        return new ChannelPool(endpoints, endpoint -> {
            int colon = endpoint.lastIndexOf(':');
            String host = endpoint.substring(0, colon);
            if (host.startsWith("[")) {
                host = host.substring(1, host.length() - 1);
            }
            int port = Integer.parseInt(endpoint.substring(colon + 1));
            Node node = new Node(endpoint);
            for (int i = 0; i < perEndpoint; i++) {
                ManagedChannelBuilder<?> b = Grpc.newChannelBuilderForAddress(host, port,
                                credentials)
                        .keepAliveTime(KEEPALIVE_SECONDS, TimeUnit.SECONDS)
                        .keepAliveTimeout(KEEPALIVE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                        .maxInboundMessageSize(MAX_INBOUND_MESSAGE_BYTES)
                        .userAgent(userAgent);
                if (tls.enabled()) {
                    tls.serverNameOverride().ifPresent(b::overrideAuthority);
                }
                ManagedChannel ch = b.build();
                node.slots.add(new Slot(node, ch, ClientInterceptors.intercept(ch, interceptor),
                        new AtomicInteger()));
            }
            return node;
        });
    }

    private static ChannelCredentials credentials(TlsSettings tls, KeyManager clientKeyManager) {
        try {
            TlsChannelCredentials.Builder b = TlsChannelCredentials.newBuilder();
            if (tls.caCertificate().isPresent()) {
                b.trustManager(tls.caCertificate().get().toFile());
            } else if (tls.trustManagerFactory().isPresent()) {
                b.trustManager(tls.trustManagerFactory().get().getTrustManagers());
            }
            if (clientKeyManager != null) {
                b.keyManager(clientKeyManager);
            } else if (tls.clientCertificate().isPresent()) {
                b.keyManager(tls.clientCertificate().get().toFile(),
                        tls.clientKey().orElseThrow().toFile());
            } else if (tls.keyManagerFactory().isPresent()) {
                b.keyManager(tls.keyManagerFactory().get().getKeyManagers());
            }
            return b.build();
        } catch (IOException | IllegalArgumentException e) {
            throw new IllegalArgumentException("cannot load the TLS configuration (" + tls + "): "
                    + e.getMessage(), e);
        }
    }

    /**
     * A channel for a best-effort call outside the retry policy, without waiting for a
     * connection.
     *
     * @return a channel with the request interceptor applied
     */
    public Channel next() {
        try (Lease lease = acquire(null, List.of(), null, false)) {
            return lease.channel();
        }
    }

    /**
     * A channel for one attempt: of {@code only}, else of a node not in {@code unreached} and
     * preferably not ejected (with every node ejected the choice is between all of them: one may
     * be back). The less loaded of two random channels.
     *
     * @param only the node to use, or {@code null} for any
     * @param unreached nodes already tried in vain
     * @param failed the previous attempt, or {@code null}: its channel is taken again only when
     *     nothing else is left
     * @param sameNode whether the other channels of the failed attempt's node are as good as those
     *     of another node
     * @return the channel (close it)
     */
    public Lease acquire(Node only, Collection<Node> unreached, Lease failed, boolean sameNode) {
        List<Node> candidates = only != null ? List.of(only)
                : prefer(nodes, n -> !unreached.contains(n));
        long now = System.nanoTime();
        candidates = prefer(candidates, n -> !n.ejected(now));
        if (failed != null && !sameNode) {
            candidates = prefer(candidates, n -> n != failed.node());
        }
        List<Slot> slots = new ArrayList<>();
        for (Node n : candidates) {
            slots.addAll(n.slots);
        }
        if (failed != null) {
            slots = prefer(slots, s -> s != failed.slot);
        }
        ThreadLocalRandom random = ThreadLocalRandom.current();
        Slot a = slots.get(random.nextInt(slots.size()));
        Slot b = slots.get(random.nextInt(slots.size()));
        return new Lease(b.inFlight().get() < a.inFlight().get() ? b : a);
    }

    /** The items that pass {@code test}, or all of them when none does. */
    private static <T> List<T> prefer(List<T> items, Predicate<T> test) {
        List<T> out = new ArrayList<>(items.size());
        for (T x : items) {
            if (test.test(x)) {
                out.add(x);
            }
        }
        return out.isEmpty() ? items : out;
    }

    /**
     * Whether a node is left that is not in {@code unreached}.
     *
     * @param unreached nodes already tried in vain
     * @return the flag
     */
    public boolean others(Collection<Node> unreached) {
        return !unreached.containsAll(nodes);
    }

    /**
     * The nodes that get calls.
     *
     * @return the endpoints of the settings, then the discovered ones
     */
    public List<Node> nodes() {
        return nodes;
    }

    /**
     * Makes {@code addresses} the discovered nodes (R10). The endpoints of the settings stay; a
     * node already known keeps its channels.
     *
     * @param addresses normalized {@code host:port} entries
     */
    public void announced(Collection<String> addresses) {
        lock.lock();
        try {
            if (closed) {
                return;
            }
            LinkedHashSet<Node> now = new LinkedHashSet<>(seeds);
            for (String a : addresses) {
                now.add(known.computeIfAbsent(a, connector));
            }
            nodes = List.copyOf(now);
        } finally {
            lock.unlock();
        }
    }

    private static void awaitConnection(ManagedChannel ch, Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        ConnectivityState state = ch.getState(true);
        while (state == ConnectivityState.IDLE || state == ConnectivityState.CONNECTING) {
            long left = deadline - System.nanoTime();
            if (left <= 0) {
                throw ErrorMapper.local(3002, "no connection within the connect timeout ("
                        + timeout.toMillis() + " ms)", null);
            }
            CountDownLatch changed = new CountDownLatch(1);
            ch.notifyWhenStateChanged(state, changed::countDown);
            try {
                changed.await(left, TimeUnit.NANOSECONDS);
            } catch (InterruptedException e) {
                throw ErrorMapper.cancelled("connecting", e);
            }
            state = ch.getState(true);
        }
    }

    /**
     * Shuts every channel down: graceful for up to 5 s, then in-flight calls are cancelled.
     */
    @Override
    public void close() {
        List<ManagedChannel> managed = new ArrayList<>();
        lock.lock();
        try {
            closed = true;
            known.values().forEach(n -> n.slots.forEach(s -> managed.add(s.managed())));
        } finally {
            lock.unlock();
        }
        for (ManagedChannel ch : managed) {
            ch.shutdown();
        }
        boolean interrupted = false;
        for (ManagedChannel ch : managed) {
            try {
                if (!ch.awaitTermination(SHUTDOWN_GRACE_SECONDS, TimeUnit.SECONDS)) {
                    ch.shutdownNow();
                }
            } catch (InterruptedException e) {
                ch.shutdownNow();
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}
