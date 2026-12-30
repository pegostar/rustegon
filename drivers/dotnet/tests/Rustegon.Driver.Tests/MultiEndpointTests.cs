// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using Grpc.Core;
using Rustegon.Driver.Internal.Transport;
using Rustegon.Driver.Tests.Conformance;
using Xunit;

namespace Rustegon.Driver.Tests;

/// <summary>
/// TC-DRV-NET-034 (FR-DRV-001, AC-DRV-003, DEC-066, DEC-067): what the scenarios of retry.yaml do not
/// reach of R9 and R10. Several nodes on the fake server, and real sockets for the failures.
/// </summary>
public sealed class MultiEndpointTests
{
    private static Dictionary<string, object?> Lost() => new() { ["transport"] = "UNAVAILABLE" };

    private static RustegonClient Client(FakeGrpcServer fake, IEnumerable<string> endpoints, RustegonCredential? credential = null)
    {
        var s = new RustegonClientSettings
        {
            Credential = credential ?? RustegonCredential.ApiKey("rgn_fake_key"),
            DefaultDatabase = "fake",
            DiscoverTopology = false,
        };
        foreach (string e in endpoints)
        {
            s.Endpoints.Add(e);
        }

        return new RustegonClient(s, fake);
    }

    [Fact]
    public void tc_drv_net_034_an_unreachable_node_is_left_aside_longer_each_time()
    {
        var node = new Node(new Internal.Endpoint("a", 1));
        long now = 1_000;
        foreach (long seconds in new[] { 5, 10, 20, 40, 60, 60 })
        {
            // Once per outage, however many calls fail with it.
            node.Eject(now);
            node.Eject(now);
            Assert.True(node.IsEjected(now + (seconds * 1000) - 1));
            now += seconds * 1000;
            Assert.False(node.IsEjected(now));
        }

        node.Eject(now);
        node.Reached();
        Assert.False(node.IsEjected(now));
        node.Eject(now);
        Assert.False(node.IsEjected(now + 5000));
    }

    [Fact]
    public async Task tc_drv_net_034_a_write_is_not_sent_elsewhere_when_its_node_is_gone()
    {
        using var nodes = new FakeNodes(3);
        using var fake = new FakeGrpcServer(new Dictionary<string, object?> { ["DocumentService.Insert"] = new List<object?> { Lost(), new Dictionary<string, object?>() } });
        fake.OnCall = c => fake.Down[c.Node] = true;
        await using RustegonClient client = Client(fake, nodes.Addresses);
        UnavailableException e = await Assert.ThrowsAsync<UnavailableException>(() =>
            client.GetDatabase().GetCollection<RDocument>("c").InsertOneAsync(new RDocument { { "_id", 1 } }, cancellationToken: TestContext.Current.CancellationToken));

        // The first error (the lost answer), not the refused connection of the retry.
        Assert.Equal("UNAVAILABLE", e.Message);
        FakeCall only = Assert.Single(fake.Calls);
        Node gone = Assert.Single(client.Executor.Pool.Nodes, n => n.IsEjected(Environment.TickCount64));
        Assert.Equal(only.Node, gone.Endpoint.Authority);
    }

    [Fact]
    public async Task tc_drv_net_034_a_lost_commit_is_resolved_by_another_node_when_its_own_is_gone()
    {
        var ct = TestContext.Current.CancellationToken;
        using var nodes = new FakeNodes(3);
        using var fake = new FakeGrpcServer(new Dictionary<string, object?> { ["TransactionService.Commit"] = new List<object?> { Lost() } });
        fake.OnCall = c =>
        {
            if (c.Rpc == "TransactionService.Commit")
            {
                fake.Down[c.Node] = true;
            }
        };
        await using RustegonClient client = Client(fake, nodes.Addresses);
        await using ITransaction txn = await client.BeginTransactionAsync(cancellationToken: ct);
        CommitOutcomeUnknownException unknown = await Assert.ThrowsAsync<CommitOutcomeUnknownException>(() => txn.CommitAsync(ct));
        Assert.Equal(TransactionOutcome.Committed, await unknown.ResolveAsync(ct));
        Assert.NotEqual(fake.Calls.Single(c => c.Rpc == "TransactionService.Commit").Node, fake.Calls.Single(c => c.Rpc == "TransactionService.Status").Node);
    }

    [Fact]
    public async Task tc_drv_net_034_announced_nodes_come_and_go_and_the_endpoints_stay()
    {
        await using var client = new RustegonClient("rustegon://a:1");
        ChannelPool pool = client.Executor.Pool;
        IReadOnlyList<Node> Announce(params string[] addresses)
        {
            pool.Announced(addresses);
            return pool.Nodes;
        }

        IReadOnlyList<Node> first = Announce("A:1", "b:1", "no address:", "c:1");
        Assert.Equal(["a:1", "b:1", "c:1"], first.Select(n => n.Endpoint.Authority));
        IReadOnlyList<Node> second = Announce("c:1", "d:1");
        Assert.Equal(["a:1", "c:1", "d:1"], second.Select(n => n.Endpoint.Authority));
        Assert.Same(first[2], second[1]);

        // What a node that left holds (a transaction, a cursor) still reaches it.
        using ChannelPool.Lease held = pool.Acquire(only: first[1]);
        Assert.Same(first[1], held.Slot.Node);
    }

    [Fact]
    public async Task tc_drv_net_034_a_failed_discovery_is_not_reported_nor_repeated_at_once()
    {
        var ct = TestContext.Current.CancellationToken;
        using var fake = new FakeGrpcServer(new Dictionary<string, object?> { ["SessionService.GetServerInfo"] = new List<object?> { Lost() } });
        var s = new RustegonClientSettings { Endpoints = { "fake.invalid:7700" } };
        await using var client = new RustegonClient(s, fake);
        await client.PingAsync(ct);
        await client.PingAsync(ct);
        Assert.Equal(["SessionService.Ping", "SessionService.GetServerInfo", "SessionService.Ping"], fake.Calls.Select(c => c.Rpc));
        Assert.Single(client.Executor.Pool.Nodes);
    }

    [Fact]
    public async Task tc_drv_net_034_a_shared_login_that_cannot_connect_is_tried_on_the_other_callers_nodes()
    {
        var ct = TestContext.Current.CancellationToken;
        using var nodes = new FakeNodes(2);
        using var fake = new FakeGrpcServer(null);
        fake.Down[nodes.Addresses[0]] = true;
        await using RustegonClient client = Client(fake, nodes.Addresses, RustegonCredential.Scram(FakeGrpcServer.ScramUser, FakeGrpcServer.ScramPassword));
        IReadOnlyList<Node> all = client.Executor.Pool.Nodes;

        // The first caller logs in on the node that is down; the others, on the live one, join it.
        all[1].Eject(Environment.TickCount64);
        Task first = client.PingAsync(ct);
        all[1].Reached();
        all[0].Eject(Environment.TickCount64);
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => client.PingAsync(ct)).Append(first));
        Assert.Equal(9, fake.Calls.Count(c => c.Rpc == "SessionService.Ping"));
        Assert.Single(fake.Calls, c => c.Rpc == "AuthService.Authenticate");
        Assert.False(all[1].IsEjected(Environment.TickCount64));
    }

    [Fact]
    public async Task tc_drv_net_034_an_import_skips_an_unreachable_node_and_keeps_its_input()
    {
        using var nodes = new FakeNodes(2);
        using var fake = new FakeGrpcServer(null);
        fake.Down[nodes.Addresses[0]] = true;
        await using RustegonClient client = Client(fake, nodes.Addresses);

        // Left aside, the node that is up is not the first choice.
        client.Executor.Pool.Nodes[1].Eject(Environment.TickCount64);
        int read = 0;
        IEnumerable<RDocument> Documents()
        {
            read++;
            yield return new RDocument { { "_id", 1 } };
        }

        // The fake server has no import: UNIMPLEMENTED proves that the call got there.
        RustegonException e = await Assert.ThrowsAnyAsync<RustegonException>(() =>
            client.GetDatabase().GetCollection<RDocument>("c").ImportDocumentsAsync(Documents(), cancellationToken: TestContext.Current.CancellationToken));
        Assert.Equal(StatusCode.Unimplemented, Assert.IsType<RpcException>(e.InnerException).StatusCode);
        Assert.InRange(read, 0, 1);
    }

    [Theory]
    [InlineData("refused", true)]
    [InlineData("refused-tls-name", true)]
    [InlineData("no-tls", true)]
    [InlineData("silent-tls", true)]
    [InlineData("closed", false)]
    public async Task tc_drv_net_034_a_connection_that_never_opened_is_told_from_a_lost_one(string server, bool neverConnected)
    {
        // Real sockets: this pins how Grpc.Net and SocketsHttpHandler report each failure.
        var ct = TestContext.Current.CancellationToken;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        if (server.StartsWith("refused", StringComparison.Ordinal))
        {
            listener.Stop();
        }
        else if (server != "silent-tls")
        {
            _ = Task.Run(
            async () =>
            {
                while (true)
                {
                    using TcpClient peer = await listener.AcceptTcpClientAsync(ct);
                    byte[] some = new byte[512];
                    if (await peer.GetStream().ReadAsync(some, ct) > 0)
                    {
                        // HTTP/2 SETTINGS, so that the request is sent, or no TLS at all.
                        await peer.GetStream().WriteAsync(new byte[] { 0, 0, 0, 4, 0, 0, 0, 0, 0 }, ct);
                        await Task.Delay(200, ct);
                    }
                }
            },
            ct);
        }

        var s = new RustegonClientSettings { Endpoints = { $"127.0.0.1:{port}" }, MaxRetries = 0, ConnectTimeout = TimeSpan.FromSeconds(3) };
        s.Tls.Enabled = server.EndsWith("tls", StringComparison.Ordinal);
        if (server == "refused-tls-name")
        {
            s.Tls.Enabled = true;
            s.Tls.ServerName = "node.example";
        }

        await using var client = new RustegonClient(s);
        RustegonException e = await Assert.ThrowsAnyAsync<RustegonException>(() => client.PingAsync(ct));
        Assert.True(neverConnected == ErrorMapper.NeverConnected(e), e.InnerException!.ToString());
        Assert.Equal(3002, e.Code);
    }

    /// <summary>
    /// R9: calls waiting for one connection that cannot be opened learn it together. The HTTP layer
    /// hands a failed attempt to one call and dials again for the next (on Windows a closed port takes
    /// two seconds to refuse; elsewhere it refuses at once and this test passes without telling).
    /// </summary>
    [Fact]
    public async Task tc_drv_net_034_calls_waiting_for_one_connection_fail_together()
    {
        System.Threading.CancellationToken ct = TestContext.Current.CancellationToken;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        var s = new RustegonClientSettings
        {
            Endpoints = { $"127.0.0.1:{port}" },
            MaxRetries = 0,
            ConnectionsPerEndpoint = 1,
            ConnectTimeout = TimeSpan.FromSeconds(1),
        };
        s.Tls.Enabled = true;
        s.Tls.ServerName = "node.example";
        await using var client = new RustegonClient(s);

        var watch = System.Diagnostics.Stopwatch.StartNew();
        RustegonException[] errors = await Task.WhenAll(
            Enumerable.Range(0, 8).Select(_ => Assert.ThrowsAnyAsync<RustegonException>(() => client.PingAsync(ct))));

        Assert.All(errors, e => Assert.True(e.Code == 3002 && ErrorMapper.NeverConnected(e), e.InnerException!.ToString()));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(4), $"{watch.Elapsed}");
    }
}
