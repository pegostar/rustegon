// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-CHAOS-020: transactions through faulty links, one line of outcome each. The contract is
//! in `scripts/chaos-drivers.sh`; the harness that breaks the links and checks the outcomes is
//! `tc_chaos_020_*` in `bins/rustegond/tests/cluster.rs`.

// A test tool: it stops on a bad environment and its output is its result.
#![allow(clippy::panic, clippy::expect_used, clippy::print_stdout)]

use std::time::{Duration, Instant};

use rustegon::{Client, ErrorClass, Filter, TransactionOptions, Update, doc};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

#[tokio::main]
async fn main() -> rustegon::Result<()> {
    let client = Client::from_connection_string(&env("RUSTEGON_URI"))?;
    let base: i64 = env("CHAOS_BASE").parse().expect("CHAOS_BASE");
    let end = Instant::now() + Duration::from_secs(env("CHAOS_SECS").parse().expect("CHAOS_SECS"));
    let worker = async |w: i64| {
        let mut id = base + 100 + w;
        while Instant::now() < end {
            let done = client
                .with_transaction(TransactionOptions::new(), |tx| async move {
                    let items = tx.collection("items");
                    items.insert_one(doc! { "_id" => id }).await?;
                    items
                        .insert_one(doc! { "_id" => id + 1_000_000_000 })
                        .await?;
                    let count = Update::new().inc("n", 1i64);
                    items.update_one(Filter::id(base + w), count).await?;
                    Ok(())
                })
                .await;
            match done {
                Ok(()) => println!("committed {id}"),
                Err(e) if e.is(ErrorClass::CommitOutcomeUnknown) => println!("unknown {id} {e}"),
                Err(e) => println!("failed {id} {e}"),
            }
            id += 4;
        }
    };
    tokio::join!(worker(0), worker(1), worker(2), worker(3));
    client.close().await;
    Ok(())
}
