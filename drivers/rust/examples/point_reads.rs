// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! BM-DRV-01, the native client's side: point reads one at a time. The contract, shared with
//! `bench/drivers/`, is in `scripts/bench-drivers.sh`.

// A benchmark tool: it stops on a bad environment and its output is its result.
#![allow(clippy::panic, clippy::expect_used, clippy::print_stdout)]

use std::time::Instant;

use rustegon::Client;

#[tokio::main]
async fn main() -> rustegon::Result<()> {
    let uri = std::env::var("RUSTEGON_URI").expect("RUSTEGON_URI");
    let client = Client::from_connection_string(&uri)?;
    let items = client.default_database().collection("point_reads");
    let mut micros = Vec::with_capacity(20_000);
    for n in 0..30_000i64 {
        let begun = Instant::now();
        let found = items.find_by_id(n * 7919 % 1000).await?;
        let took = begun.elapsed();
        assert!(found.is_some(), "a document is missing");
        if n >= 10_000 {
            micros.push(took.as_secs_f64() * 1e6);
        }
    }
    micros.sort_by(f64::total_cmp);
    println!("{:.1} {:.1}", micros[9_999], micros[19_799]);
    client.close().await;
    Ok(())
}
