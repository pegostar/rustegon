// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package rustegon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	pb "github.com/pegostar/rustegon/drivers/go/internal/pb/rustegon/v1"
	"github.com/pegostar/rustegon/drivers/go/rdoc"
)

// Change streams and data subscriptions (ChangeStreamService; data-model.md §9, FR-CDC-001…005,
// PD-356).
//
// A ChangeStream (Collection.Watch, Database.Watch, Client.Watch) delivers the committed changes
// of its scope in commit order, from now or after a resume token. Subscriptions
// (Client.CreateSubscription, …) are named, durable positions consumed in batches by a
// SubscriptionConsumer: an acknowledged batch is never delivered again, an unacknowledged one is
// delivered again (to this or another consumer) after the acknowledgement timeout or when its
// consumer closes.
//
// Streams are not resumed automatically: after a failure (also RGN-3001/RGN-3002) open a new
// stream with ResumeAfter(stream.ResumeToken()). The calls are not transactional and are
// refused on transaction handles.

// closeTimeout is the longest wait of SubscriptionConsumer.Close for the server to end the call.
const closeTimeout = 5 * time.Second

// ChangeEvent is a committed change of one document.
type ChangeEvent struct {
	// Operation is "insert", "update" or "delete".
	Operation string
	// Database and Collection name the document's collection.
	Database, Collection string
	// ID is the document's _id.
	ID any
	// CommitTimestamp is the commit timestamp of the change.
	CommitTimestamp HLCTimestamp
	// UpdatedFields holds, for an update, the fields set with their new values; else nil.
	UpdatedFields rdoc.Document
	// RemovedFields holds, for an update, the paths removed.
	RemovedFields []string
	// FullDocument is the document after the change, when asked for; else nil.
	FullDocument rdoc.Document
	// FullDocumentBeforeChange is the document before the change, when asked for; else nil.
	FullDocumentBeforeChange rdoc.Document
	// Reason is "user", or "ttl" for a document deleted by expiry.
	Reason string
	// ResumeToken resumes after this event (not a secret).
	ResumeToken []byte
}

func eventOf(e *pb.ChangeEvent) (*ChangeEvent, error) {
	// A document that is present is never nil, so callers can test presence with != nil.
	document := func(d *pb.Document) (rdoc.Document, error) {
		if d == nil {
			return nil, nil
		}
		out, err := decodeDoc(d)
		if err == nil && out == nil {
			out = rdoc.Document{}
		}
		return out, err
	}
	out := &ChangeEvent{
		Operation:       e.GetOp(),
		Database:        e.GetDatabase(),
		Collection:      e.GetCollection(),
		CommitTimestamp: HLCTimestamp{WallNanos: e.GetCommitTs().GetWallNs(), Logical: e.GetCommitTs().GetLogical()},
		RemovedFields:   e.GetUpdateDescription().GetRemoved(),
		Reason:          e.GetReason(),
		ResumeToken:     e.GetResumeToken(),
	}
	var err error
	if e.GetKey() != nil {
		if out.ID, err = rdoc.DecodeValue(e.GetKey().GetRdocValue()); err != nil {
			return nil, codecError(err)
		}
	}
	if out.UpdatedFields, err = document(e.GetUpdateDescription().GetUpdated()); err != nil {
		return nil, err
	}
	if out.FullDocument, err = document(e.FullDocument); err != nil {
		return nil, err
	}
	if out.FullDocumentBeforeChange, err = document(e.FullDocumentBeforeChange); err != nil {
		return nil, err
	}
	return out, nil
}

func millis(d time.Duration) uint32 {
	return uint32(min(int64(^uint32(0)), max(0, d.Milliseconds())))
}

// headerRecv is the part of a generated streaming client openStream needs.
type headerRecv[T any] interface {
	Header() (metadata.MD, error)
	Recv() (*T, error)
}

// openStream opens a long-lived streaming call (a change stream, a subscription consumer) and
// returns once the server accepted it, so an error of the open surfaces here and what is
// committed afterwards is delivered. The open follows the retry policy of spec. The call carries
// the usual headers and no deadline, and it outlives ctx, which only bounds the open: the
// returned cancel ends it.
func openStream[T any, S headerRecv[T]](ctx context.Context, x *executor, spec callSpec, open func(context.Context, grpc.ClientConnInterface, ...grpc.CallOption) (S, error)) (S, context.CancelFunc, error) {
	var none S
	if err := x.checkOpen(); err != nil {
		return none, nil, err
	}
	a := x.newAttempts(spec)
	for {
		s := a.acquire()
		var stream S
		var cancel context.CancelFunc
		var carrier peer.Peer
		authorization, err := x.auth.authorization(ctx, s)
		loggedIn := err == nil
		if err == nil {
			var sctx context.Context
			if sctx, err = a.outgoing(context.WithoutCancel(ctx), authorization); err == nil {
				sctx, cancel = context.WithCancel(sctx)
				stop := context.AfterFunc(ctx, cancel)
				if stream, err = open(sctx, s.conn, grpc.Peer(&carrier)); err == nil {
					var md metadata.MD
					// A refused call ends without headers (trailers-only): grpc-go then
					// returns no metadata and no error here, and Recv has the status.
					if md, err = stream.Header(); err == nil && md == nil {
						if _, err = stream.Recv(); errors.Is(err, io.EOF) {
							err = nil // Ended without events: the first Next reports the end.
						}
					}
				}
				if !stop() {
					err = ctx.Err() // ctx ended the open, whatever the call then reported.
				}
				if err != nil {
					cancel()
				}
			}
		}
		s.inFlight.Add(-1)
		if err == nil {
			s.node.reached()
			x.discover(ctx)
			return stream, cancel, nil
		}
		if err = a.failed(ctx, mapCallError(ctx, err, &carrier), s, authorization, loggedIn); err != nil {
			return none, nil, err
		}
	}
}

// streamError is the error of a failed read of a stream: the caller's own Close or context, or
// else what ended the call.
func streamError(ctx context.Context, closed bool, what string, err error) error {
	if closed {
		return closedError(what + " is closed")
	}
	if ctx.Err() != nil {
		return fmt.Errorf("rustegon: operation cancelled: %w", ctx.Err())
	}
	return mapError(ctx, err)
}

// ChangeStream is a running change stream. Read it with Next from one goroutine; Close and
// ResumeToken may be called from any goroutine. Always Close it.
type ChangeStream struct {
	stream grpc.ServerStreamingClient[pb.WatchResponse]
	cancel context.CancelFunc
	token  atomic.Pointer[[]byte]
	closed atomic.Bool
}

func watch(ctx context.Context, x *executor, database, collection string, opts []OpOption) (*ChangeStream, error) {
	o := collect(opts)
	req := &pb.WatchRequest{
		Scope:                    &pb.ChangeScope{Database: database, Collection: collection},
		Filter:                   o.changeFilter,
		FullDocument:             o.fullDocument,
		FullDocumentBeforeChange: o.fullDocumentBefore,
		ResumeToken:              o.resumeAfter,
		ResolvedIntervalMs:       millis(o.resolvedInterval),
	}
	// Opening is idempotent (nothing was delivered yet), so it is retried like a read.
	stream, cancel, err := openStream(ctx, x, callSpec{kind: opRead}, func(ctx context.Context, cc grpc.ClientConnInterface, o ...grpc.CallOption) (grpc.ServerStreamingClient[pb.WatchResponse], error) {
		return pb.NewChangeStreamServiceClient(cc).Watch(ctx, req, o...)
	})
	if err != nil {
		return nil, err
	}
	s := &ChangeStream{stream: stream, cancel: cancel}
	token := slices.Clone(o.resumeAfter)
	s.token.Store(&token)
	return s, nil
}

// Next waits for the next change, as long as it takes; it returns nil, nil when the server
// ended the stream. Resolved checkpoints are not surfaced: they only advance ResumeToken.
// Cancelling ctx ends the stream (a gRPC stream has no per-read context). After Close the error
// matches ErrClosed; otherwise it is the error that ended the stream (RGN-1032 for an expired
// token, transport errors, …).
func (s *ChangeStream) Next(ctx context.Context) (*ChangeEvent, error) {
	if s.closed.Load() {
		return nil, closedError("the change stream is closed")
	}
	stop := context.AfterFunc(ctx, s.cancel)
	defer stop()
	for {
		m, err := s.stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		if err != nil {
			return nil, streamError(ctx, s.closed.Load(), "the change stream", err)
		}
		switch item := m.GetItem().(type) {
		case *pb.WatchResponse_Event:
			e, err := eventOf(item.Event)
			if err != nil {
				return nil, err
			}
			s.token.Store(&e.ResumeToken)
			return e, nil
		case *pb.WatchResponse_Resolved:
			token := item.Resolved.GetResumeToken()
			s.token.Store(&token)
		}
	}
}

// ResumeToken returns the token to resume after (no I/O): that of the last event Next returned,
// or of a later checkpoint it passed over; before that the ResumeAfter option, else empty.
func (s *ChangeStream) ResumeToken() []byte { return slices.Clone(*s.token.Load()) }

// Close ends the stream (cancels the call). It is idempotent; a later Next fails with ErrClosed.
func (s *ChangeStream) Close() error {
	s.closed.Store(true)
	s.cancel()
	return nil
}

// SubscriptionInfo is a subscription as the server stores it.
type SubscriptionInfo struct {
	// Name is the subscription name.
	Name string
	// Database and Collection are the scope ("" database: the cluster; "" collection: the database).
	Database, Collection string
	// Filter is the RGQL predicate over the event document, or "".
	Filter string
	// FullDocument and FullDocumentBeforeChange tell which images the events carry.
	FullDocument, FullDocumentBeforeChange bool
	// Concurrent is true in concurrent mode, false in single mode.
	Concurrent bool
	// Partitions is the number of partitions (1 in single mode).
	Partitions int
	// AckTimeout is the time before an unacknowledged batch is delivered again.
	AckTimeout time.Duration
	// BatchMax is the number of events per batch.
	BatchMax int
	// Frontiers holds the acknowledged position of each partition, as resume tokens.
	Frontiers [][]byte
	// CreatedAtMs is the creation time, Unix milliseconds.
	CreatedAtMs int64
}

func infoOf(i *pb.SubscriptionInfo) SubscriptionInfo {
	s := i.GetSpec()
	return SubscriptionInfo{
		Name:                     s.GetName(),
		Database:                 s.GetScope().GetDatabase(),
		Collection:               s.GetScope().GetCollection(),
		Filter:                   s.GetFilter(),
		FullDocument:             s.GetFullDocument(),
		FullDocumentBeforeChange: s.GetFullDocumentBeforeChange(),
		Concurrent:               s.GetMode() == pb.SubscriptionMode_SUBSCRIPTION_MODE_CONCURRENT,
		Partitions:               int(s.GetPartitions()),
		AckTimeout:               time.Duration(s.GetAckTimeoutMs()) * time.Millisecond,
		BatchMax:                 int(s.GetBatchMax()),
		Frontiers:                i.GetFrontiers(),
		CreatedAtMs:              i.GetCreatedAtMs(),
	}
}

// Watch watches the whole cluster (FR-CDC-001): the committed changes of every collection, from
// now or after ResumeAfter. It returns once the server accepted the stream; ctx bounds the open
// only. Options: ChangeFilter, FullDocument, FullDocumentBeforeChange, ResumeAfter,
// ResolvedInterval. Needs change_stream on cluster. Errors: RGN-1001/1010…1012 (options,
// filter), RGN-1032 (expired token), RGN-4002.
func (c *Client) Watch(ctx context.Context, opts ...OpOption) (*ChangeStream, error) {
	return watch(ctx, c.exec, "", "", opts)
}

// CreateSubscription creates the data subscription name (FR-CDC-005). Options: Scope (default:
// the whole cluster), ChangeFilter, FullDocument, FullDocumentBeforeChange, Concurrent (default:
// single mode), AckTimeout, BatchMax, StartAfter. It is never retried alone (a lost reply would
// turn the retry into RGN-1031). Errors: RGN-1031 for a taken name, RGN-1030 for an unknown
// scope, RGN-1032 for an expired StartAfter, RGN-4002.
func (c *Client) CreateSubscription(ctx context.Context, name string, opts ...OpOption) (SubscriptionInfo, error) {
	if name == "" {
		return SubscriptionInfo{}, argumentError("empty subscription name")
	}
	o := collect(opts)
	spec := &pb.SubscriptionSpec{
		Name:                     name,
		Scope:                    &pb.ChangeScope{Database: o.scopeDatabase, Collection: o.scopeCollection},
		Filter:                   o.changeFilter,
		FullDocument:             o.fullDocument,
		FullDocumentBeforeChange: o.fullDocumentBefore,
		Mode:                     pb.SubscriptionMode_SUBSCRIPTION_MODE_SINGLE,
		AckTimeoutMs:             millis(o.ackTimeout),
		BatchMax:                 uint32(max(0, o.batchMax)),
	}
	if o.partitions != nil {
		spec.Mode = pb.SubscriptionMode_SUBSCRIPTION_MODE_CONCURRENT
		spec.Partitions = uint32(max(0, *o.partitions))
	}
	var r *pb.CreateSubscriptionResponse
	err := c.exec.unary(ctx, callSpec{kind: opNoRetry, timeout: o.timeout}, func(ctx context.Context, cc grpc.ClientConnInterface, co ...grpc.CallOption) (err error) {
		r, err = pb.NewChangeStreamServiceClient(cc).CreateSubscription(ctx, &pb.CreateSubscriptionRequest{Spec: spec, StartFrom: o.startAfter}, co...)
		return err
	})
	if err != nil {
		return SubscriptionInfo{}, err
	}
	return infoOf(r.GetSubscription()), nil
}

// DeleteSubscription deletes the subscription name (never retried alone). Errors: RGN-1030 for
// an unknown name, RGN-4002.
func (c *Client) DeleteSubscription(ctx context.Context, name string, opts ...OpOption) (bool, error) {
	if name == "" {
		return false, argumentError("empty subscription name")
	}
	var r *pb.DeleteSubscriptionResponse
	err := c.exec.unary(ctx, callSpec{kind: opNoRetry, timeout: collect(opts).timeout}, func(ctx context.Context, cc grpc.ClientConnInterface, co ...grpc.CallOption) (err error) {
		r, err = pb.NewChangeStreamServiceClient(cc).DeleteSubscription(ctx, &pb.DeleteSubscriptionRequest{Name: name}, co...)
		return err
	})
	return r.GetDeleted(), err
}

// ListSubscriptions returns the subscriptions the caller can see, in name order.
func (c *Client) ListSubscriptions(ctx context.Context, opts ...OpOption) ([]SubscriptionInfo, error) {
	var r *pb.ListSubscriptionsResponse
	err := c.exec.unary(ctx, callSpec{kind: opRead, timeout: collect(opts).timeout}, func(ctx context.Context, cc grpc.ClientConnInterface, co ...grpc.CallOption) (err error) {
		r, err = pb.NewChangeStreamServiceClient(cc).ListSubscriptions(ctx, &pb.ListSubscriptionsRequest{}, co...)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := make([]SubscriptionInfo, 0, len(r.GetSubscriptions()))
	for _, i := range r.GetSubscriptions() {
		out = append(out, infoOf(i))
	}
	return out, nil
}

// ChangeBatch is a batch of a subscription; acknowledge it with SubscriptionConsumer.Ack.
type ChangeBatch struct {
	// ID is the batch id (the same when the batch is delivered again).
	ID uint64
	// Events holds the events, at most the subscription's BatchMax.
	Events []*ChangeEvent
}

// SubscriptionConsumer is a worker attached to a subscription (Client.Consume). Use Next and Ack
// from one goroutine; always Close it (its unacknowledged batch then goes to another consumer).
type SubscriptionConsumer struct {
	stream grpc.BidiStreamingClient[pb.ConsumeRequest, pb.ConsumeResponse]
	cancel context.CancelFunc
	// recv serialises Recv between Next and the drain of Close (a stream has one reader).
	recv   sync.Mutex
	closed atomic.Bool
}

// Consume attaches a worker to the subscription name and returns once the server accepted it;
// ctx bounds the open only. It is never retried alone (each attempt attaches a worker). Errors:
// RGN-1030 for an unknown name, RGN-4002.
func (c *Client) Consume(ctx context.Context, name string) (*SubscriptionConsumer, error) {
	if name == "" {
		return nil, argumentError("empty subscription name")
	}
	start := &pb.ConsumeRequest{Msg: &pb.ConsumeRequest_Start{Start: &pb.ConsumeStart{Name: name}}}
	stream, cancel, err := openStream(ctx, c.exec, callSpec{kind: opNoRetry}, func(ctx context.Context, cc grpc.ClientConnInterface, o ...grpc.CallOption) (grpc.BidiStreamingClient[pb.ConsumeRequest, pb.ConsumeResponse], error) {
		stream, err := pb.NewChangeStreamServiceClient(cc).Consume(ctx, o...)
		if err != nil {
			return nil, err
		}
		// io.EOF: the server already ended the call; its status comes from the receive side.
		if err := stream.Send(start); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		return stream, nil
	})
	if err != nil {
		return nil, err
	}
	return &SubscriptionConsumer{stream: stream, cancel: cancel}, nil
}

func (w *SubscriptionConsumer) closedErr() error {
	return closedError("the subscription consumer is closed")
}

// Next waits for the next batch, as long as it takes; it returns nil, nil when the server ended
// the stream. Cancelling ctx ends the consumer. After Close the error matches ErrClosed.
func (w *SubscriptionConsumer) Next(ctx context.Context) (*ChangeBatch, error) {
	if w.closed.Load() {
		return nil, w.closedErr()
	}
	stop := context.AfterFunc(ctx, w.cancel)
	defer stop()
	w.recv.Lock()
	r, err := w.stream.Recv()
	w.recv.Unlock()
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	if err != nil {
		return nil, streamError(ctx, w.closed.Load(), "the subscription consumer", err)
	}
	batch := &ChangeBatch{ID: r.GetBatchId(), Events: make([]*ChangeEvent, 0, len(r.GetEvents()))}
	for _, e := range r.GetEvents() {
		ev, err := eventOf(e)
		if err != nil {
			return nil, err
		}
		batch.Events = append(batch.Events, ev)
	}
	return batch, nil
}

// Ack acknowledges batch: it is never delivered again. The acknowledgement is sent in order on
// the call; a failure of the call shows on the next Next. After Close, or once the call ended,
// the error matches ErrClosed.
func (w *SubscriptionConsumer) Ack(batch *ChangeBatch) error {
	if batch == nil {
		return argumentError("nil batch")
	}
	if w.closed.Load() {
		return w.closedErr()
	}
	err := w.stream.Send(&pb.ConsumeRequest{Msg: &pb.ConsumeRequest_Ack{Ack: &pb.ConsumeAck{BatchId: batch.ID}}})
	if errors.Is(err, io.EOF) {
		return closedError("the subscription consumer's call ended")
	}
	return mapError(context.Background(), err)
}

// Close detaches the worker. It is idempotent. The request stream is ended and the server's end
// of the call awaited (at most 5 s), so every acknowledgement sent before is applied; batches
// that arrive meanwhile are dropped (unacknowledged: delivered again). A later Next or Ack fails
// with ErrClosed.
func (w *SubscriptionConsumer) Close() error {
	if w.closed.Swap(true) {
		return nil
	}
	_ = w.stream.CloseSend()
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.recv.Lock()
		defer w.recv.Unlock()
		for {
			if _, err := w.stream.Recv(); err != nil {
				return
			}
		}
	}()
	t := time.NewTimer(closeTimeout)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
	// Releases the call; after a timeout it also ends the drain.
	w.cancel()
	return nil
}

// Watch watches every collection of the database (FR-CDC-001), from now or after ResumeAfter;
// see Client.Watch. Needs change_stream on the database. On a transaction handle it fails with
// ErrArgument.
func (d *Database) Watch(ctx context.Context, opts ...OpOption) (*ChangeStream, error) {
	if err := d.ctx.notTransactional("Watch"); err != nil {
		return nil, err
	}
	if err := d.ctx.check(); err != nil {
		return nil, err
	}
	return watch(ctx, d.ctx.exec, d.ctx.database, "", opts)
}

// Watch watches the collection (FR-CDC-001): its committed changes in commit order, from now or
// after ResumeAfter; see Client.Watch. The stream is open on the server when Watch returns, so
// a later write is delivered. Needs change_stream on the collection. On a transaction handle it
// fails with ErrArgument. Errors: also RGN-1030 (collection).
func (c *Collection) Watch(ctx context.Context, opts ...OpOption) (*ChangeStream, error) {
	if err := c.ctx.notTransactional("Watch"); err != nil {
		return nil, err
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	return watch(ctx, c.ctx.exec, c.ctx.database, c.name, opts)
}
