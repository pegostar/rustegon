// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package rustegon

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/pegostar/rustegon/drivers/go/rdoc"
)

// Bulk import fast path (FR-BLK-002, PD-328) against a real node.

func importDatabase(t *testing.T, name string) (context.Context, *Client, *Database) {
	t.Helper()
	s := requireServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	c := adminClient(t, s, WithDefaultDatabase(name))
	t.Cleanup(func() {
		_, _ = c.DropDatabase(context.Background(), name, IfExists())
		_ = c.Close(context.Background())
	})
	if _, err := c.CreateDatabase(ctx, name, IfNotExists()); err != nil {
		t.Fatal(err)
	}
	return ctx, c, c.Database("")
}

func countDocs(ctx context.Context, t *testing.T, coll *Collection, f Filter) []rdoc.Document {
	t.Helper()
	all, err := coll.Find(f).All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// TC-DRV-GO-031 (FR-BLK-002): CREATE over several small batches; ids generated server-side.
func TestTCDrvGo031ImportCreate(t *testing.T) {
	ctx, _, db := importDatabase(t, "go_import_create")
	var docs []rdoc.Document
	for i := 0; i < 250; i++ {
		if i%5 == 0 {
			docs = append(docs, rdoc.Document{{Name: "gen", Value: true}, {Name: "n", Value: i}, {Name: "pad", Value: "0123456789abcdef"}})
		} else {
			docs = append(docs, rdoc.Document{{Name: "_id", Value: i}, {Name: "gen", Value: false}, {Name: "n", Value: i}})
		}
	}
	coll := db.Collection("items")
	r, err := coll.ImportDocuments(ctx, slices.Values(docs), BatchBytes(2048))
	if err != nil {
		t.Fatal(err)
	}
	if r.Documents != 250 || r.Bytes == 0 || r.VisibleAt == (HLCTimestamp{}) {
		t.Fatalf("result %+v", r)
	}
	if n := len(countDocs(ctx, t, coll, EmptyFilter())); n != 250 {
		t.Fatalf("%d documents", n)
	}
	gen := countDocs(ctx, t, coll, Eq("gen", true))
	if len(gen) != 50 {
		t.Fatalf("%d generated", len(gen))
	}
	for _, d := range gen {
		id, _ := d.Get("_id")
		if _, ok := id.(rdoc.ObjectID); !ok {
			t.Fatalf("generated _id = %#v", id)
		}
	}
}

// TC-DRV-GO-032 (FR-BLK-002): REPLACE_EMPTY keeps the unique index; a non-empty target is refused
// with RGN-1031 reason=not_empty and nothing changes.
func TestTCDrvGo032ImportReplaceEmpty(t *testing.T) {
	ctx, _, db := importDatabase(t, "go_import_replace")
	if _, err := db.CreateCollection(ctx, "users"); err != nil {
		t.Fatal(err)
	}
	coll := db.Collection("users")
	if _, err := coll.CreateIndex(ctx, "by_email", Asc("email"), Unique()); err != nil {
		t.Fatal(err)
	}
	var docs []rdoc.Document
	for i := 0; i < 10; i++ {
		docs = append(docs, rdoc.Document{{Name: "_id", Value: i}, {Name: "email", Value: "u" + string(rune('a'+i)) + "@x"}})
	}
	r, err := coll.ImportDocuments(ctx, slices.Values(docs), Target(ImportReplaceEmpty))
	if err != nil || r.Documents != 10 {
		t.Fatalf("import %+v %v", r, err)
	}
	if d, found, err := coll.FindByID(ctx, 3); err != nil || !found {
		t.Fatalf("find: %v %v", found, err)
	} else if v, _ := d.Get("email"); v != "ud@x" {
		t.Fatalf("email = %v", v)
	}
	if _, err := coll.InsertOne(ctx, rdoc.Document{{Name: "_id", Value: 100}, {Name: "email", Value: "ua@x"}}); !errors.Is(err, ClassDuplicateKey) {
		t.Fatalf("unique index after import: %v", err)
	}
	more := []rdoc.Document{{{Name: "_id", Value: 200}, {Name: "email", Value: "new@x"}}}
	_, err = coll.ImportDocuments(ctx, slices.Values(more), Target(ImportReplaceEmpty))
	var e *Error
	if !errors.As(err, &e) || e.Code != 1031 || e.Details["reason"] != "not_empty" {
		t.Fatalf("non-empty target: %v", err)
	}
	if n := len(countDocs(ctx, t, coll, EmptyFilter())); n != 10 {
		t.Fatalf("%d documents after the refused import", n)
	}
}

// TC-DRV-GO-033 (FR-BLK-002): a duplicate _id fails with RGN-1005 and leaves no collection.
func TestTCDrvGo033ImportDuplicateID(t *testing.T) {
	ctx, _, db := importDatabase(t, "go_import_dup")
	docs := []rdoc.Document{{{Name: "_id", Value: 1}}, {{Name: "_id", Value: 2}}, {{Name: "_id", Value: 1}}}
	_, err := db.Collection("dup").ImportDocuments(ctx, slices.Values(docs))
	var e *Error
	if !errors.As(err, &e) || e.Code != CodeDuplicateKey {
		t.Fatalf("duplicate _id: %v", err)
	}
	names, err := db.ListCollectionNames(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(names, "dup") {
		t.Fatalf("collection left behind: %v", names)
	}
}

// TC-DRV-GO-034 (FR-BLK-002): BatchBytes outside 1…4 MiB is refused before any RPC (no server:
// the endpoint is never dialled, the input never read).
func TestTCDrvGo034ImportBatchBytesValidation(t *testing.T) {
	c, err := New(WithEndpoints("127.0.0.1:1"), WithDefaultDatabase("db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(context.Background()) }()
	coll := c.Database("").Collection("x")
	docs := func(func(rdoc.Document) bool) { t.Fatal("input read") }
	for _, n := range []int{0, -1, 4194305} {
		if _, err := coll.ImportDocuments(context.Background(), docs, BatchBytes(n)); !errors.Is(err, ErrArgument) {
			t.Fatalf("BatchBytes(%d): %v", n, err)
		}
	}
}
