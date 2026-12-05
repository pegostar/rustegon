// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package rustegon

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pegostar/rustegon/drivers/go/rdoc"
)

// TC-DRV-GO-035 (FR-CDC-001, FR-CDC-005, PD-356): what the shared conformance cases do not show
// — an event's database, commit timestamp and resume token, the stream's token following it,
// Watch refused on a transaction handle, the stored definition of a subscription and the batch
// id kept by a redelivery.
func TestTCDrvGo035ChangeStreamAndSubscriptionDetails(t *testing.T) {
	s := requireServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	const dbName, subName = "go_cdc035", "go_cdc035_s"
	c := adminClient(t, s, WithDefaultDatabase(dbName))
	defer func() { _ = c.Close(ctx) }()
	if _, err := c.CreateDatabase(ctx, dbName, IfNotExists()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = c.DeleteSubscription(context.Background(), subName)
		_, _ = c.DropDatabase(context.Background(), dbName, IfExists())
	}()
	db := c.Database("")
	if _, err := db.CreateCollection(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	coll := db.Collection("c")

	stream, err := coll.Watch(ctx, ResolvedInterval(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Close() }()
	if len(stream.ResumeToken()) != 0 {
		t.Fatal("a stream opened from now has an empty token")
	}
	if _, err := coll.InsertOne(ctx, rdoc.Document{{Name: "_id", Value: 1}}); err != nil {
		t.Fatal(err)
	}
	e, err := stream.Next(ctx)
	if err != nil || e == nil {
		t.Fatalf("next = %+v %v", e, err)
	}
	if e.Operation != "insert" || e.Database != dbName || e.Collection != "c" || e.ID != int64(1) || e.Reason != "user" {
		t.Fatalf("event = %+v", e)
	}
	if e.CommitTimestamp.WallNanos == 0 || len(e.ResumeToken) == 0 || !bytes.Equal(stream.ResumeToken(), e.ResumeToken) {
		t.Fatalf("timestamp / token: %+v, stream token %x", e, stream.ResumeToken())
	}
	if err := errors.Join(stream.Close(), stream.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Next(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("next after close: %v", err)
	}

	tx, err := c.BeginTransaction(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Collection("c").Watch(ctx); !errors.Is(err, ErrArgument) {
		t.Fatalf("watch in a transaction: %v", err)
	}
	if err := tx.Close(ctx); err != nil {
		t.Fatal(err)
	}

	info, err := c.CreateSubscription(ctx, subName, Scope(dbName, "c"), ChangeFilter("op = 'insert'"), FullDocument(),
		AckTimeout(7*time.Second), BatchMax(10), StartAfter(e.ResumeToken))
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != subName || info.Database != dbName || info.Collection != "c" || info.Filter != "op = 'insert'" ||
		!info.FullDocument || info.FullDocumentBeforeChange || info.Concurrent ||
		info.AckTimeout != 7*time.Second || info.BatchMax != 10 || len(info.Frontiers) != 1 || info.CreatedAtMs <= 0 {
		t.Fatalf("info = %+v", info)
	}
	listed, err := c.ListSubscriptions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, i := range listed {
		found = found || i.Name == subName
	}
	if !found {
		t.Fatalf("not listed: %+v", listed)
	}

	if _, err := coll.InsertOne(ctx, rdoc.Document{{Name: "_id", Value: 2}}); err != nil {
		t.Fatal(err)
	}
	w, err := c.Consume(ctx, subName)
	if err != nil {
		t.Fatal(err)
	}
	first, err := w.Next(ctx)
	// Started after the first insert: only the second one.
	if err != nil || first == nil || len(first.Events) != 1 || first.Events[0].ID != int64(2) || first.Events[0].FullDocument == nil {
		t.Fatalf("first batch = %+v %v", first, err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = c.Consume(ctx, subName)
	if err != nil {
		t.Fatal(err)
	}
	again, err := w.Next(ctx)
	if err != nil || again == nil || again.ID != first.ID {
		t.Fatalf("a redelivery keeps the batch id: %+v %v (first %d)", again, err, first.ID)
	}
	if err := w.Ack(again); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(w.Close(), w.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Next(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("next after close: %v", err)
	}
	if err := w.Ack(again); !errors.Is(err, ErrClosed) {
		t.Fatalf("ack after close: %v", err)
	}

	if deleted, err := c.DeleteSubscription(ctx, subName); err != nil || !deleted {
		t.Fatalf("delete = %v %v", deleted, err)
	}
}
