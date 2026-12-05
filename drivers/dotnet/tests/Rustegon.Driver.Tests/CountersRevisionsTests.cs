// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Rustegon.Driver.Tests.Conformance;
using Rustegon.Driver.TestServer;
using Xunit;
using V1 = Rustegon.V1;

namespace Rustegon.Driver.Tests;

/// <summary>
/// TC-DRV-NET-032 (FR-CNT-001, FR-REV-002, PD-323): the counters handle and the revision
/// operations put what they are given on the wire — one <c>DocumentService.Counters</c> call per
/// increment / read / delete, the transaction id of a transaction-bound collection, the write
/// concern outside transactions only — and decode the replies (absent counter value = null,
/// absent revision = null). Observed on the fake gRPC server.
/// </summary>
public sealed class CountersRevisionsWireTests
{
    private static T Last<T>(FakeGrpcServer fake, string rpc)
        where T : class => (T)fake.Calls.Last(c => c.Rpc == rpc).Request!;

    private static Dictionary<string, object?> Ok(Dictionary<string, object?> body) => new() { ["ok"] = body };

    [Fact]
    public async Task tc_drv_net_032_counters_and_revisions_requests_and_replies()
    {
        var fake = new FakeGrpcServer(new Dictionary<string, object?>
        {
            ["DocumentService.Counters"] = new List<object?>
            {
                Ok(new() { ["counters"] = new List<object?> { new Dictionary<string, object?> { ["name"] = "a", ["value"] = 3L }, new Dictionary<string, object?> { ["name"] = "b" } } }),
            },
            ["DocumentService.ListRevisions"] = new List<object?> { Ok(new() { ["revisions"] = new List<object?> { new Dictionary<string, object?> { ["_id"] = 1L, ["n"] = 1L } } }) },
            ["DocumentService.Revert"] = new List<object?> { Ok(new() { ["document"] = new Dictionary<string, object?> { ["_id"] = 1L, ["n"] = 0L }, ["inserted"] = true }) },
        });
        var s = new RustegonClientSettings
        {
            Tls = new TlsSettings { Enabled = false },
            Credential = RustegonCredential.ApiKey("rgn_fake_key"),
            DefaultDatabase = "fake",
            ConnectionsPerEndpoint = 1,
        };
        s.Endpoints.Add("fake.invalid:7700");
        await using var client = new RustegonClient(s, fake);
        var ct = TestContext.Current.CancellationToken;
        IRustegonCollection<RDocument> c = client.GetDatabase().GetCollection<RDocument>("c");

        // Counters(id) does no I/O; each call is one request with only its own part set.
        IDocumentCounters counters = c.Counters(7);
        Assert.DoesNotContain(fake.Calls, call => call.Rpc == "DocumentService.Counters");
        await counters.IncrementAsync("views", cancellationToken: ct);
        V1.CountersRequest inc = Last<V1.CountersRequest>(fake, "DocumentService.Counters");
        Assert.Equal(("fake", "c", 7L), (inc.Database, inc.Collection, RDocReader.ReadValue(inc.Id.RdocValue.Span).AsInt64()));
        Assert.Equal(("views", 1L), (inc.Increments.Single().Name, inc.Increments.Single().Delta));
        Assert.Empty(inc.Names);
        Assert.Empty(inc.Deletes);
        Assert.False(inc.HasTxnId);

        IReadOnlyList<CounterValue> read = await counters.GetAsync(["a", "b"], ct);
        Assert.Equal([new CounterValue("a", 3), new CounterValue("b", null)], read);
        V1.CountersRequest get = Last<V1.CountersRequest>(fake, "DocumentService.Counters");
        Assert.Equal(["a", "b"], get.Names);
        Assert.Empty(get.Increments);
        await counters.GetAsync(cancellationToken: ct);
        Assert.Empty(Last<V1.CountersRequest>(fake, "DocumentService.Counters").Names);

        await counters.DeleteAsync("a", ct);
        V1.CountersRequest del = Last<V1.CountersRequest>(fake, "DocumentService.Counters");
        Assert.Equal(["a"], del.Deletes);
        Assert.Empty(del.Increments);

        // Invalid arguments fail before any I/O.
        int before = fake.Calls.Count;
        await Assert.ThrowsAsync<ArgumentException>(() => counters.IncrementAsync(string.Empty, cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentException>(() => c.GetRevisionAsync(1, string.Empty, ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => c.ListRevisionsAsync(1, -1, ct));
        Assert.Equal(before, fake.Calls.Count);

        // Revisions outside a transaction: the write concern goes with Revert only.
        IReadOnlyList<RDocument> revisions = await c.ListRevisionsAsync(1, 5, ct);
        Assert.Equal("{\"_id\":1,\"n\":1}", revisions.Single().ToJson());
        Assert.Equal(5u, Last<V1.ListRevisionsRequest>(fake, "DocumentService.ListRevisions").Limit);
        Assert.Null(await c.GetRevisionAsync(1, "r1", ct));
        Assert.Equal("r1", Last<V1.GetRevisionRequest>(fake, "DocumentService.GetRevision").Rev);
        RevertResult<RDocument> reverted = await c.RevertAsync(1, "r1", ct);
        Assert.True(reverted.Inserted);
        Assert.Equal("{\"_id\":1,\"n\":0}", reverted.Document.ToJson());
        Assert.NotNull(Last<V1.RevertRequest>(fake, "DocumentService.Revert").Options);
        Assert.Empty(await c.ListDeletedRevisionsAsync(ct));

        // A collection of a transaction sends its id on every request (and no write concern).
        await using (ITransaction txn = await client.BeginTransactionAsync(cancellationToken: ct))
        {
            IRustegonCollection<RDocument> tc = txn.Collection<RDocument>("c");
            await tc.Counters(7).IncrementAsync("views", 2, ct);
            await tc.ListRevisionsAsync(1, cancellationToken: ct);
            await tc.GetRevisionAsync(1, "r1", ct);
            await tc.RevertAsync(1, "r1", ct);
            await tc.ListDeletedRevisionsAsync(ct);
            Assert.Equal(FakeGrpcServer.FakeTxnId, Last<V1.CountersRequest>(fake, "DocumentService.Counters").TxnId);
            Assert.False(Last<V1.ListRevisionsRequest>(fake, "DocumentService.ListRevisions").HasLimit);
            Assert.Equal(FakeGrpcServer.FakeTxnId, Last<V1.ListRevisionsRequest>(fake, "DocumentService.ListRevisions").TxnId);
            Assert.Equal(FakeGrpcServer.FakeTxnId, Last<V1.GetRevisionRequest>(fake, "DocumentService.GetRevision").TxnId);
            V1.RevertRequest revert = Last<V1.RevertRequest>(fake, "DocumentService.Revert");
            Assert.Equal(FakeGrpcServer.FakeTxnId, revert.TxnId);
            Assert.Null(revert.Options);
            Assert.Equal(FakeGrpcServer.FakeTxnId, Last<V1.ListDeletedRevisionsRequest>(fake, "DocumentService.ListDeletedRevisions").TxnId);
            await txn.CommitAsync(ct);
        }
    }
}

/// <summary>
/// TC-DRV-NET-032 (FR-CNT-001, FR-REV-001, FR-REV-002, PD-323) against <c>rustegond</c>: counters
/// add up, read in request order or all in name order, are deleted and restart from zero, and
/// need the document (RGN-1030); with revisions turned on, replaces keep the previous versions,
/// a revision is read by its <c>_rev</c>, written back by a revert, and a deleted document's
/// revisions are in the revision bin until a revert inserts it again.
/// </summary>
[Collection(ServerGroup.Name)]
public sealed class CountersRevisionsIntegrationTests
{
    private readonly ServerFixture _fixture;

    public CountersRevisionsIntegrationTests(ServerFixture fixture)
    {
        _fixture = fixture;
    }

    private async Task<IRustegonDatabase> DatabaseAsync()
    {
        RustegonTestServer server = _fixture.Require();
        string db = "net_cr_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4));
        RustegonClientSettings s = server.Settings(RustegonCredential.Scram(RustegonTestServer.AdminUser, server.AdminPassword));
        s.DefaultDatabase = db;
        var client = new RustegonClient(s);
        Assert.True(await client.CreateDatabaseAsync(db, cancellationToken: TestContext.Current.CancellationToken));
        _fixture.OnDispose(async () =>
        {
            await client.DropDatabaseAsync(db, new DropOptions { IfExists = true });
            await client.DisposeAsync();
        });
        return client.GetDatabase();
    }

    [Fact]
    public async Task tc_drv_net_032_counters_increment_get_delete_against_the_server()
    {
        var ct = TestContext.Current.CancellationToken;
        IRustegonDatabase db = await DatabaseAsync();
        IRustegonCollection<RDocument> items = db.GetCollection<RDocument>("items");
        await items.InsertOneAsync(new RDocument { { "_id", 1 } }, cancellationToken: ct);

        IDocumentCounters counters = items.Counters(1);
        await counters.IncrementAsync("views", 5, ct);
        await counters.IncrementAsync("views", -2, ct);
        await counters.IncrementAsync("likes", cancellationToken: ct);
        Assert.Equal([new CounterValue("views", 3), new CounterValue("nope", null)], await counters.GetAsync(["views", "nope"], ct));
        Assert.Equal([new CounterValue("likes", 1), new CounterValue("views", 3)], await counters.GetAsync(cancellationToken: ct));

        await counters.DeleteAsync("views", ct);
        await counters.DeleteAsync("views", ct);
        Assert.Equal([new CounterValue("views", null)], await counters.GetAsync(["views"], ct));
        await counters.IncrementAsync("views", 2, ct);
        Assert.Equal([new CounterValue("views", 2)], await counters.GetAsync(["views"], ct));

        // Counters are not fields of the document.
        RDocument stored = (await items.FindByIdAsync(1, cancellationToken: ct))!;
        Assert.False(stored.ContainsKey("views") || stored.ContainsKey("likes"));

        var missing = await Assert.ThrowsAsync<RustegonClientException>(() => items.Counters(9).IncrementAsync("views", cancellationToken: ct));
        Assert.Equal((1030, "NotFound"), (missing.Code, missing.Name));
        await Assert.ThrowsAsync<RustegonClientException>(() => items.Counters(9).GetAsync(cancellationToken: ct));
    }

    [Fact]
    public async Task tc_drv_net_032_revisions_list_get_revert_and_deleted_bin_against_the_server()
    {
        var ct = TestContext.Current.CancellationToken;
        IRustegonDatabase db = await DatabaseAsync();
        IRustegonCollection<RDocument> items = db.GetCollection<RDocument>("items");
        await items.InsertOneAsync(new RDocument { { "_id", 1 }, { "n", 0 } }, cancellationToken: ct);
        await foreach (RDocument _ in db.QueryAsync<RDocument>("ALTER COLLECTION items SET REVISIONS (ENABLED)").WithCancellation(ct))
        {
        }

        string rev0 = (await items.FindByIdAsync(1, cancellationToken: ct))!["_rev"].AsString();
        await items.ReplaceOneAsync(Filter.Id(1), new RDocument { { "n", 1 } }, cancellationToken: ct);
        await items.ReplaceOneAsync(Filter.Id(1), new RDocument { { "n", 2 } }, cancellationToken: ct);

        Assert.Equal([1L, 0L], (await items.ListRevisionsAsync(1, cancellationToken: ct)).Select(d => d["n"].AsInt64()));
        Assert.Equal([1L], (await items.ListRevisionsAsync(1, 1, ct)).Select(d => d["n"].AsInt64()));
        Assert.Equal(0, (await items.GetRevisionAsync(1, rev0, ct))!["n"].AsInt64());

        RevertResult<RDocument> reverted = await items.RevertAsync(1, rev0, ct);
        Assert.False(reverted.Inserted);
        Assert.Equal(0, reverted.Document["n"].AsInt64());
        Assert.NotEqual(rev0, reverted.Document["_rev"].AsString());

        // The revision bin: a deleted document keeps its revisions; a revert inserts it again.
        string rev = reverted.Document["_rev"].AsString();
        Assert.Empty(await items.ListDeletedRevisionsAsync(ct));
        await items.DeleteOneAsync(Filter.Id(1), cancellationToken: ct);
        Assert.Equal([0L], (await items.ListDeletedRevisionsAsync(ct)).Select(d => d["n"].AsInt64()));
        RevertResult<RDocument> restored = await items.RevertAsync(1, rev, ct);
        Assert.True(restored.Inserted);
        Assert.Empty(await items.ListDeletedRevisionsAsync(ct));

        var invalid = await Assert.ThrowsAsync<RustegonClientException>(() => items.GetRevisionAsync(1, "not-a-rev", ct));
        Assert.Equal(1001, invalid.Code);
    }
}
