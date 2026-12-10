// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package rustegon

import (
	"context"
	"math"

	"google.golang.org/grpc"

	pb "github.com/pegostar/rustegon/drivers/go/internal/pb/rustegon/v1"
	"github.com/pegostar/rustegon/drivers/go/rdoc"
)

// Document counters and revisions (FR-CNT-001, FR-REV-002, PD-323; data-model.md §10, §11).

// DocumentCounters is the counters handle of one document (Collection.Counters). Every call is
// one DocumentService.Counters request; the document must exist (RGN-1030).
type DocumentCounters struct {
	coll *Collection
	id   any
}

// CounterValue is one counter read by DocumentCounters.Get; Value is nil for a counter never
// incremented (or deleted).
type CounterValue struct {
	Name  string
	Value *int64
}

// Counters returns the counters handle of the document with _id = id (no I/O).
func (c *Collection) Counters(id any) *DocumentCounters {
	return &DocumentCounters{coll: c, id: id}
}

// Increment adds delta (negative decrements) to the counter name.
func (d *DocumentCounters) Increment(ctx context.Context, name string, delta int64, opts ...OpOption) error {
	_, err := d.call(ctx, opWrite, &pb.CountersRequest{Increments: []*pb.CounterIncrement{{Name: name, Delta: delta}}}, opts)
	return err
}

// Delete removes the counter name (an absent counter is no error; a later increment restarts at 0).
func (d *DocumentCounters) Delete(ctx context.Context, name string, opts ...OpOption) error {
	_, err := d.call(ctx, opWrite, &pb.CountersRequest{Deletes: []string{name}}, opts)
	return err
}

// Get reads the named counters in request order; without names, every counter in name order.
func (d *DocumentCounters) Get(ctx context.Context, names ...string) ([]CounterValue, error) {
	r, err := d.call(ctx, opRead, &pb.CountersRequest{Names: names}, nil)
	if err != nil {
		return nil, err
	}
	out := make([]CounterValue, 0, len(r.GetCounters()))
	for _, v := range r.GetCounters() {
		out = append(out, CounterValue{Name: v.GetName(), Value: v.Value})
	}
	return out, nil
}

func (d *DocumentCounters) call(ctx context.Context, kind opKind, req *pb.CountersRequest, opts []OpOption) (*pb.CountersResponse, error) {
	c := d.coll
	if err := c.check(); err != nil {
		return nil, err
	}
	idv, err := valueProto(d.id)
	if err != nil {
		return nil, err
	}
	o := collect(opts)
	req.Database, req.Collection, req.Id, req.TxnId = c.ctx.database, c.name, idv, c.ctx.txnID()
	var r *pb.CountersResponse
	err = c.ctx.exec.unary(ctx, c.ctx.spec(kind, o), func(ctx context.Context, cc grpc.ClientConnInterface, co ...grpc.CallOption) (err error) {
		r, err = pb.NewDocumentServiceClient(cc).Counters(ctx, req, co...)
		return err
	})
	return r, err
}

// RevertResult is the outcome of Collection.Revert: the new version and whether the document had
// been deleted and was inserted again.
type RevertResult struct {
	Document rdoc.Document
	Inserted bool
}

func decodeDocs(ds []*pb.Document) ([]rdoc.Document, error) {
	out := make([]rdoc.Document, 0, len(ds))
	for _, p := range ds {
		d, err := decodeDoc(p)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// ListRevisions returns the kept revisions of the document, newest first (the current version is
// not a revision); limit <= 0 returns all of them.
func (c *Collection) ListRevisions(ctx context.Context, id any, limit int, opts ...OpOption) ([]rdoc.Document, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	idv, err := valueProto(id)
	if err != nil {
		return nil, err
	}
	req := &pb.ListRevisionsRequest{Database: c.ctx.database, Collection: c.name, Id: idv, TxnId: c.ctx.txnID()}
	if limit > 0 {
		l := uint32(min(limit, math.MaxInt32))
		req.Limit = &l
	}
	var r *pb.ListRevisionsResponse
	err = c.ctx.exec.unary(ctx, c.ctx.spec(opRead, collect(opts)), func(ctx context.Context, cc grpc.ClientConnInterface, co ...grpc.CallOption) (err error) {
		r, err = pb.NewDocumentServiceClient(cc).ListRevisions(ctx, req, co...)
		return err
	})
	if err != nil {
		return nil, err
	}
	return decodeDocs(r.GetRevisions())
}

// GetRevision returns the revision that had _rev = rev; found is false when there is none.
func (c *Collection) GetRevision(ctx context.Context, id any, rev string, opts ...OpOption) (doc rdoc.Document, found bool, err error) {
	if err := c.check(); err != nil {
		return nil, false, err
	}
	idv, err := valueProto(id)
	if err != nil {
		return nil, false, err
	}
	req := &pb.GetRevisionRequest{Database: c.ctx.database, Collection: c.name, Id: idv, Rev: rev, TxnId: c.ctx.txnID()}
	var r *pb.GetRevisionResponse
	err = c.ctx.exec.unary(ctx, c.ctx.spec(opRead, collect(opts)), func(ctx context.Context, cc grpc.ClientConnInterface, co ...grpc.CallOption) (err error) {
		r, err = pb.NewDocumentServiceClient(cc).GetRevision(ctx, req, co...)
		return err
	})
	if err != nil || r.GetRevision() == nil {
		return nil, false, err
	}
	doc, err = decodeDoc(r.GetRevision())
	return doc, err == nil, err
}

// Revert writes the revision that had _rev = rev back as a new version (RGN-1030 when there is
// none); a deleted document is inserted again.
func (c *Collection) Revert(ctx context.Context, id any, rev string, opts ...OpOption) (RevertResult, error) {
	if err := c.check(); err != nil {
		return RevertResult{}, err
	}
	idv, err := valueProto(id)
	if err != nil {
		return RevertResult{}, err
	}
	o := collect(opts)
	req := &pb.RevertRequest{Database: c.ctx.database, Collection: c.name, Id: idv, Rev: rev, TxnId: c.ctx.txnID(), Options: c.ctx.writeOptions(o)}
	var r *pb.RevertResponse
	err = c.ctx.exec.unary(ctx, c.ctx.spec(opWrite, o), func(ctx context.Context, cc grpc.ClientConnInterface, co ...grpc.CallOption) (err error) {
		r, err = pb.NewDocumentServiceClient(cc).Revert(ctx, req, co...)
		return err
	})
	if err != nil {
		return RevertResult{}, err
	}
	doc, err := decodeDoc(r.GetDocument())
	if err != nil {
		return RevertResult{}, err
	}
	return RevertResult{Document: doc, Inserted: r.GetInserted()}, nil
}

// ListDeletedRevisions returns the newest revision of each deleted document whose revisions are
// kept (the revision bin), in _id order.
func (c *Collection) ListDeletedRevisions(ctx context.Context, opts ...OpOption) ([]rdoc.Document, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	req := &pb.ListDeletedRevisionsRequest{Database: c.ctx.database, Collection: c.name, TxnId: c.ctx.txnID()}
	var r *pb.ListDeletedRevisionsResponse
	err := c.ctx.exec.unary(ctx, c.ctx.spec(opRead, collect(opts)), func(ctx context.Context, cc grpc.ClientConnInterface, co ...grpc.CallOption) (err error) {
		r, err = pb.NewDocumentServiceClient(cc).ListDeletedRevisions(ctx, req, co...)
		return err
	})
	if err != nil {
		return nil, err
	}
	return decodeDocs(r.GetDocuments())
}
