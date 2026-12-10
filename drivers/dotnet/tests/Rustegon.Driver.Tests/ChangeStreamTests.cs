// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Rustegon.Driver.TestServer;
using Xunit;

namespace Rustegon.Driver.Tests;

/// <summary>
/// TC-DRV-NET-033 (FR-CDC-001, FR-CDC-005, PD-356) against <c>rustegond</c>: what the shared
/// conformance cases (<c>changes/</c>) do not show — an event's database, commit timestamp and
/// resume token, the stream's token following it, <c>WatchAsync</c> refused on a transaction's
/// handle, the stored definition of a subscription and the batch id kept by a redelivery.
/// </summary>
[Collection(ServerGroup.Name)]
public sealed class ChangeStreamIntegrationTests
{
    private readonly ServerFixture _fixture;

    public ChangeStreamIntegrationTests(ServerFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    public async Task tc_drv_net_033_change_stream_and_subscription_details()
    {
        var ct = TestContext.Current.CancellationToken;
        RustegonTestServer server = _fixture.Require();
        string db = "net_cdc_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4));
        string sub = db + "_s";
        RustegonClientSettings s = server.Settings(RustegonCredential.Scram(RustegonTestServer.AdminUser, server.AdminPassword));
        s.DefaultDatabase = db;
        await using var client = new RustegonClient(s);
        Assert.True(await client.CreateDatabaseAsync(db, cancellationToken: ct));
        try
        {
            IRustegonDatabase database = client.GetDatabase();
            await database.CreateCollectionAsync("c", cancellationToken: ct);
            IRustegonCollection<RDocument> c = database.GetCollection<RDocument>("c");

            ChangeEvent e;
            await using (IChangeStream stream = await c.WatchAsync(new ChangeStreamOptions { ResolvedInterval = TimeSpan.FromMilliseconds(100) }, ct))
            {
                Assert.True(stream.ResumeToken.IsEmpty, "opened from now");
                await c.InsertOneAsync(new RDocument { { "_id", 1 } }, cancellationToken: ct);
                e = (await stream.NextAsync(ct))!;
                Assert.Equal(("insert", db, "c", "user"), (e.Operation, e.Database, e.Collection, e.Reason));
                Assert.Equal(1, e.Id.AsInt64());
                Assert.True(e.CommitTimestamp.WallNanos > 0);
                Assert.False(e.ResumeToken.IsEmpty);
                Assert.Equal(e.ResumeToken.ToArray(), stream.ResumeToken.ToArray());
                await stream.DisposeAsync();
                await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.NextAsync(ct));
            }

            await using (ITransaction txn = await client.BeginTransactionAsync(cancellationToken: ct))
            {
                await Assert.ThrowsAsync<NotSupportedException>(() => txn.Collection<RDocument>("c").WatchAsync(cancellationToken: ct));
                await Assert.ThrowsAsync<NotSupportedException>(() => txn.GetDatabase(db).WatchAsync(cancellationToken: ct));
            }

            SubscriptionInfo info = await client.CreateSubscriptionAsync(
                sub,
                new SubscriptionOptions
                {
                    Database = db,
                    Collection = "c",
                    Filter = "op = 'insert'",
                    FullDocument = true,
                    AckTimeout = TimeSpan.FromSeconds(7),
                    BatchMax = 10,
                    StartAfter = e.ResumeToken,
                },
                ct);
            Assert.Equal((sub, db, "c", "op = 'insert'"), (info.Name, info.Database, info.Collection, info.Filter));
            Assert.True(info.FullDocument && !info.FullDocumentBeforeChange && !info.Concurrent);
            Assert.Equal((TimeSpan.FromSeconds(7), 10), (info.AckTimeout, info.BatchMax));
            Assert.Single(info.Frontiers);
            Assert.True(info.CreatedAtMs > 0);
            IReadOnlyList<SubscriptionInfo> listed = await client.ListSubscriptionsAsync(ct);
            Assert.Contains(listed, i => i.Name == sub);

            await c.InsertOneAsync(new RDocument { { "_id", 2 } }, cancellationToken: ct);
            ChangeBatch first;
            await using (ISubscriptionConsumer w = await client.ConsumeAsync(sub, ct))
            {
                first = (await w.NextAsync(ct))!;
                ChangeEvent only = Assert.Single(first.Events); // started after the first insert
                Assert.Equal(2, only.Id.AsInt64());
                Assert.NotNull(only.FullDocument);
            }

            ISubscriptionConsumer again = await client.ConsumeAsync(sub, ct);
            ChangeBatch redelivered = (await again.NextAsync(ct))!;
            Assert.Equal(first.Id, redelivered.Id); // a redelivery keeps the batch id
            await again.AckAsync(redelivered, ct);
            await again.DisposeAsync();
            await again.DisposeAsync();
            await Assert.ThrowsAsync<ObjectDisposedException>(() => again.NextAsync(ct));
            await Assert.ThrowsAsync<ObjectDisposedException>(() => again.AckAsync(redelivered, ct));

            Assert.True(await client.DeleteSubscriptionAsync(sub, ct));
        }
        finally
        {
            await client.DropDatabaseAsync(db, new DropOptions { IfExists = true }, TestContext.Current.CancellationToken);
        }
    }
}
