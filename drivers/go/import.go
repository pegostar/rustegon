// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package rustegon

import (
	"context"
	"errors"
	"io"
	"iter"

	"google.golang.org/grpc"

	pb "github.com/pegostar/rustegon/drivers/go/internal/pb/rustegon/v1"
	"github.com/pegostar/rustegon/drivers/go/rdoc"
)

// ImportTarget is what ImportDocuments does with the target collection; the zero value is
// ImportCreate.
type ImportTarget int

// Import targets.
const (
	// ImportCreate: the collection must not exist; it is created as a plain collection.
	ImportCreate ImportTarget = iota
	// ImportReplaceEmpty: the collection exists and is empty; it is replaced by one with the same
	// options, indexes and validator (a non-empty target fails with RGN-1031, reason not_empty).
	ImportReplaceEmpty
)

const (
	defaultImportBatchBytes = 1 << 20
	maxImportBatchBytes     = 4 << 20
)

// HLCTimestamp is a hybrid logical clock timestamp of the server.
type HLCTimestamp struct {
	// WallNanos is the physical component, nanoseconds since the Unix epoch.
	WallNanos uint64
	// Logical is the logical component.
	Logical uint32
}

// ImportResult reports a bulk import.
type ImportResult struct {
	// Documents is the number of documents imported.
	Documents uint64
	// Bytes is the size of the stored documents (RDoc).
	Bytes uint64
	// VisibleAt is the commit timestamp: every document is visible at it and above, none below.
	VisibleAt HLCTimestamp
}

// ImportDocuments loads docs into the collection through the bulk import fast path
// (ImportService.Import, FR-BLK-002, PD-328): nothing is visible until the end, then every
// document at once at VisibleAt; any error leaves nothing (the collection absent, or the empty
// target unchanged). Options: Target (ImportCreate, the default, or ImportReplaceEmpty),
// GenerateIDs (default true: the server gives an objectId _id to documents without one),
// SkipValidation, BatchBytes (RDoc bytes per message, default 1 MiB, 1…4 MiB) and Timeout.
//
// ImportDocuments is never retried (docs is consumed as it is sent, and a failed import leaves
// nothing to resume): on a retryable error run it again with the same input. The operation
// timeout bounds the whole import, as for any call: pass a longer Timeout for long imports. It
// cannot run inside a transaction.
func (c *Collection) ImportDocuments(ctx context.Context, docs iter.Seq[rdoc.Document], opts ...OpOption) (ImportResult, error) {
	if err := c.ctx.notTransactional("ImportDocuments"); err != nil {
		return ImportResult{}, err
	}
	if err := c.check(); err != nil {
		return ImportResult{}, err
	}
	if docs == nil {
		return ImportResult{}, argumentError("nil document sequence")
	}
	o := collect(opts)
	limit := defaultImportBatchBytes
	if o.batchBytes != nil {
		limit = *o.batchBytes
		if limit < 1 || limit > maxImportBatchBytes {
			return ImportResult{}, argumentError("batch bytes must be in 1…%d, got %d", maxImportBatchBytes, limit)
		}
	}
	header := &pb.ImportHeader{Database: c.ctx.database, Collection: c.name, GenerateIds: true, SkipValidation: o.skipValid}
	if o.generateIDs != nil {
		header.GenerateIds = *o.generateIDs
	}
	switch o.importTarget {
	case ImportCreate:
		header.Target = pb.ImportTarget_IMPORT_TARGET_CREATE
	case ImportReplaceEmpty:
		header.Target = pb.ImportTarget_IMPORT_TARGET_REPLACE_EMPTY
	default:
		return ImportResult{}, argumentError("unknown import target %d", o.importTarget)
	}
	var r *pb.ImportResponse
	// opNoRetry, and delivered = true once docs is touched: the input cannot be replayed.
	_, err := c.ctx.exec.run(ctx, callSpec{kind: opNoRetry, timeout: o.timeout}, func(ctx context.Context, cc grpc.ClientConnInterface, co ...grpc.CallOption) (bool, error) {
		// Cancelling ctx on an early return aborts the stream, so the server discards the import.
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stream, err := pb.NewImportServiceClient(cc).Import(ctx, co...)
		if err != nil {
			return false, err
		}
		if err := stream.Send(&pb.ImportRequest{Msg: &pb.ImportRequest_Header{Header: header}}); err != nil {
			return false, sendError(stream, err)
		}
		batch, size := [][]byte(nil), 0
		flush := func() error {
			if len(batch) == 0 {
				return nil
			}
			err := stream.Send(&pb.ImportRequest{Msg: &pb.ImportRequest_Batch{Batch: &pb.ImportBatch{Documents: batch}}})
			batch, size = nil, 0
			return err
		}
		for d := range docs {
			p, err := encodeDoc(d)
			if err != nil {
				return true, err
			}
			// Close the batch before a document that would push it over the limit; a larger
			// document goes alone.
			if size > 0 && size+len(p.Rdoc) > limit {
				if err := flush(); err != nil {
					return true, sendError(stream, err)
				}
			}
			batch, size = append(batch, p.Rdoc), size+len(p.Rdoc)
		}
		if err := flush(); err != nil {
			return true, sendError(stream, err)
		}
		r, err = stream.CloseAndRecv()
		return true, err
	})
	if err != nil {
		return ImportResult{}, err
	}
	ts := r.GetVisibleAt()
	return ImportResult{Documents: r.GetDocuments(), Bytes: r.GetBytes(), VisibleAt: HLCTimestamp{WallNanos: ts.GetWallNs(), Logical: ts.GetLogical()}}, nil
}

// sendError returns the status of a stream whose Send failed: io.EOF means the server already
// ended the call, and its error is only available from the receive side.
func sendError(stream grpc.ClientStreamingClient[pb.ImportRequest, pb.ImportResponse], err error) error {
	if errors.Is(err, io.EOF) {
		if _, rerr := stream.CloseAndRecv(); rerr != nil {
			return rerr
		}
	}
	return err
}
