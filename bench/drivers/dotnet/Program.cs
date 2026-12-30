// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

// BM-DRV-01, the .NET driver's side: the contract is in scripts/bench-drivers.sh.
using System;
using System.Diagnostics;
using Rustegon.Driver;

var micros = new double[20_000];
await using (var client = new RustegonClient(Environment.GetEnvironmentVariable("RUSTEGON_URI")!))
{
    var items = client.GetDatabase().GetCollection<RDocument>("point_reads");
    for (int n = 0; n < 30_000; n++)
    {
        long begun = Stopwatch.GetTimestamp();
        RDocument? found = await items.FindByIdAsync(n * 7919L % 1000);
        TimeSpan took = Stopwatch.GetElapsedTime(begun);
        if (found is null)
        {
            throw new InvalidOperationException("a document is missing");
        }

        if (n >= 10_000)
        {
            micros[n - 10_000] = took.TotalMicroseconds;
        }
    }
}

Array.Sort(micros);
Console.WriteLine($"{micros[9_999]:F1} {micros[19_799]:F1}");
