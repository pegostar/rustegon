// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

// Command chaos runs transactions through faulty links and prints one line of outcome each
// (TC-CHAOS-020). The contract is in scripts/chaos-drivers.sh; the harness that breaks the
// links and checks the outcomes is tc_chaos_020_* in bins/rustegond/tests/cluster.rs.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	rustegon "github.com/pegostar/rustegon/drivers/go"
	"github.com/pegostar/rustegon/drivers/go/rdoc"
)

func number(name string) int64 {
	n, err := strconv.ParseInt(os.Getenv(name), 10, 64)
	if err != nil {
		panic(name + ": " + err.Error())
	}
	return n
}

func main() {
	client, err := rustegon.New(rustegon.WithConnectionString(os.Getenv("RUSTEGON_URI")))
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	defer func() { _ = client.Close(ctx) }()
	base := number("CHAOS_BASE")
	end := time.Now().Add(time.Duration(number("CHAOS_SECS")) * time.Second)
	var workers sync.WaitGroup
	for w := range int64(4) {
		workers.Go(func() {
			for id := base + 100 + w; time.Now().Before(end); id += 4 {
				err := client.WithTransaction(ctx, func(ctx context.Context, tx *rustegon.Transaction) error {
					items := tx.Collection("items")
					for _, one := range []int64{id, id + 1_000_000_000} {
						if _, err := items.InsertOne(ctx, rdoc.Document{{Name: "_id", Value: one}}); err != nil {
							return err
						}
					}
					_, err := items.UpdateOne(ctx, rustegon.ID(base+w), rustegon.Inc("n", int64(1)))
					return err
				})
				switch {
				case err == nil:
					fmt.Printf("committed %d\n", id)
				case errors.Is(err, rustegon.ClassCommitOutcomeUnknown):
					fmt.Printf("unknown %d %v\n", id, err)
				default:
					fmt.Printf("failed %d %v\n", id, err)
				}
			}
		})
	}
	workers.Wait()
}
