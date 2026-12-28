// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

using System;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using Rustegon.Driver;

namespace Rustegon.Driver.Chaos;

/// <summary>
/// TC-CHAOS-020: transactions through faulty links, one line of outcome each. The contract is in
/// <c>scripts/chaos-drivers.sh</c>; the harness that breaks the links and checks the outcomes is
/// <c>tc_chaos_020_*</c> in <c>bins/rustegond/tests/cluster.rs</c>.
/// </summary>
internal static class Program
{
    /// <summary>Runs four workers until the time is over.</summary>
    /// <returns>A task.</returns>
    public static async Task Main()
    {
        long origin = Number("CHAOS_BASE");
        DateTime end = DateTime.UtcNow.AddSeconds(Number("CHAOS_SECS"));
        await using var client = new RustegonClient(Environment.GetEnvironmentVariable("RUSTEGON_URI")!);
        await Task.WhenAll(Enumerable.Range(0, 4).Select(w => WorkAsync(client, origin, w, end)));
    }

    private static long Number(string name) =>
        long.Parse(Environment.GetEnvironmentVariable(name)!, CultureInfo.InvariantCulture);

    private static async Task WorkAsync(RustegonClient client, long origin, int worker, DateTime end)
    {
        for (long n = origin + 100 + worker; DateTime.UtcNow < end; n += 4)
        {
            long id = n;
            string outcome;
            try
            {
                await client.WithTransactionAsync(async (txn, ct) =>
                {
                    IRustegonCollection<RDocument> items = txn.Collection<RDocument>("items");
                    await items.InsertOneAsync(new RDocument { { "_id", id } }, cancellationToken: ct);
                    await items.InsertOneAsync(new RDocument { { "_id", id + 1_000_000_000 } }, cancellationToken: ct);
                    await items.UpdateOneAsync(Filter.Id(origin + worker), Update.Inc("n", 1L), cancellationToken: ct);
                });
                outcome = $"committed {id}";
            }
            catch (CommitOutcomeUnknownException e)
            {
                outcome = $"unknown {id} {e.Message}";
            }
            catch (RustegonException e)
            {
                outcome = $"failed {id} {e.Message}";
            }

            await Console.Out.WriteLineAsync(outcome.ReplaceLineEndings(" "));
        }
    }
}
