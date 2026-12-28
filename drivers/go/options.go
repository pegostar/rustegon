// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package rustegon

import (
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/metadata"
)

// IsolationLevel is the isolation of a transaction; the zero value is the server default
// (serializable).
type IsolationLevel int

// Isolation levels.
const (
	ServerDefaultIsolation IsolationLevel = iota
	Serializable
	Snapshot
	ReadCommitted
)

// AtomicMode is the atomicity of a bulk write (transactions.md §6, FR-BLK-001); the zero value
// is AtomicModeAuto.
type AtomicMode int

// Atomic modes of a bulk write.
const (
	// AtomicModeAuto: one transaction, a failed operation is rolled back alone and reported in
	// Errors, the others commit together; over the transaction limits the call fails with
	// RGN-2004 and a hint.
	AtomicModeAuto AtomicMode = iota
	// AtomicModeAtomic: all or nothing, any failed operation fails the call (detail "index").
	AtomicModeAtomic
	// AtomicModeNonAtomic: chunks of ChunkSize operations, each committed in its own transaction.
	AtomicModeNonAtomic
)

// ValidationLevel and ValidationAction of a collection validator (zero = server default).
type (
	ValidationLevel  int
	ValidationAction int
)

// Validation levels and actions.
const (
	ValidationDefault ValidationLevel = iota
	ValidationOff
	ValidationModerate
	ValidationStrict
)

// Validation actions.
const (
	ValidationActionDefault ValidationAction = iota
	ValidationError
	ValidationWarn
)

// Validator is a JSON Schema validator of a collection.
type Validator struct {
	// JSONSchema is the schema as JSON text.
	JSONSchema string
	Level      ValidationLevel
	Action     ValidationAction
}

// opOptions collects the per-operation options; each operation reads the ones that apply.
type opOptions struct {
	session      *Session
	timeout      time.Duration
	ifRev        *string
	upsert       bool
	unordered    bool
	atomic       AtomicMode
	chunkSize    *int
	ifExists     bool
	ifNotExists  bool
	unique       bool
	batchSize    int
	consistency  ReadConsistency
	maxStaleness time.Duration
	writeConcern WriteConcern
	validator    *Validator
	isolation    IsolationLevel
	readOnly     bool
	label        *string
	maxRetryTime *time.Duration
	causal       *bool
	importTarget ImportTarget
	generateIDs  *bool
	skipValid    bool
	batchBytes   *int
	// Change streams and subscriptions (changes.go).
	changeFilter       string
	fullDocument       bool
	fullDocumentBefore bool
	resumeAfter        []byte
	resolvedInterval   time.Duration
	scopeDatabase      string
	scopeCollection    string
	partitions         *int
	ackTimeout         time.Duration
	batchMax           int
	startAfter         []byte
}

// OpOption is an option of an operation. An option that does not apply is ignored.
type OpOption func(*opOptions)

func collect(opts []OpOption) opOptions {
	var o opOptions
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	return o
}

// InSession runs the operation in a causally consistent session.
func InSession(s *Session) OpOption { return func(o *opOptions) { o.session = s } }

// Timeout bounds the whole operation, retries included (PD-097).
func Timeout(d time.Duration) OpOption { return func(o *opOptions) { o.timeout = d } }

// IfRev makes a by-id write conditional on the document's current _rev.
func IfRev(rev string) OpOption { return func(o *opOptions) { o.ifRev = &rev } }

// Upsert makes ReplaceOne with ID insert the document when it does not exist.
func Upsert() OpOption { return func(o *opOptions) { o.upsert = true } }

// Unordered lets a bulk write continue after a failed operation.
func Unordered() OpOption { return func(o *opOptions) { o.unordered = true } }

// Atomic sets the atomicity of a bulk write (default AtomicModeAuto); ignored inside a
// transaction, which is atomic.
func Atomic(mode AtomicMode) OpOption { return func(o *opOptions) { o.atomic = mode } }

// ChunkSize sets the operations per committed chunk of an AtomicModeNonAtomic bulk write
// (default: the server's, 1000); it must be positive.
func ChunkSize(n int) OpOption { return func(o *opOptions) { o.chunkSize = &n } }

// IfExists makes a drop succeed (dropped = false) when the object does not exist.
func IfExists() OpOption { return func(o *opOptions) { o.ifExists = true } }

// IfNotExists makes a create succeed (created = false) when the object exists.
func IfNotExists() OpOption { return func(o *opOptions) { o.ifNotExists = true } }

// Unique makes an index unique.
func Unique() OpOption { return func(o *opOptions) { o.unique = true } }

// BatchSize sets the number of documents per batch of a cursor.
func BatchSize(n int) OpOption { return func(o *opOptions) { o.batchSize = n } }

// ReadConsistencyOf overrides the read consistency of a read (or a read-only transaction).
func ReadConsistencyOf(level ReadConsistency, maxStaleness time.Duration) OpOption {
	return func(o *opOptions) { o.consistency, o.maxStaleness = level, maxStaleness }
}

// WriteConcernOf overrides the write concern of a write (or a transaction).
func WriteConcernOf(wc WriteConcern) OpOption { return func(o *opOptions) { o.writeConcern = wc } }

// WithValidator sets the validator of CreateCollection.
func WithValidator(v Validator) OpOption { return func(o *opOptions) { o.validator = &v } }

// Isolation sets the isolation of a transaction.
func Isolation(level IsolationLevel) OpOption { return func(o *opOptions) { o.isolation = level } }

// ReadOnly declares a read-only transaction.
func ReadOnly() OpOption { return func(o *opOptions) { o.readOnly = true } }

// Label names a transaction: SHOW TRANSACTIONS shows it. At most 128 bytes (RGN-1001 beyond).
func Label(label string) OpOption { return func(o *opOptions) { o.label = &label } }

// MaxRetryTime bounds the retries of WithTransaction (default 2 minutes).
func MaxRetryTime(d time.Duration) OpOption { return func(o *opOptions) { o.maxRetryTime = &d } }

// CausalConsistency sets whether a session propagates causality tokens (default true).
func CausalConsistency(on bool) OpOption { return func(o *opOptions) { o.causal = &on } }

// Target sets the target mode of ImportDocuments (default ImportCreate).
func Target(t ImportTarget) OpOption { return func(o *opOptions) { o.importTarget = t } }

// GenerateIDs sets whether ImportDocuments lets the server generate an objectId _id for
// documents without one (default true; false refuses them with RGN-1001).
func GenerateIDs(on bool) OpOption { return func(o *opOptions) { o.generateIDs = &on } }

// SkipValidation makes ImportDocuments skip the collection's validator (needs restore on
// cluster).
func SkipValidation() OpOption { return func(o *opOptions) { o.skipValid = true } }

// BatchBytes sets the RDoc bytes per ImportBatch message of ImportDocuments (default 1 MiB,
// 1…4 MiB).
func BatchBytes(n int) OpOption { return func(o *opOptions) { o.batchBytes = &n } }

// ChangeFilter sets the RGQL predicate over the event document of a change stream or a
// subscription, e.g. "op = 'update' AND fullDocument.status = 'paid'" (data-model.md §9).
func ChangeFilter(rgql string) OpOption { return func(o *opOptions) { o.changeFilter = rgql } }

// FullDocument makes change events carry the document after the change (insert, update).
func FullDocument() OpOption { return func(o *opOptions) { o.fullDocument = true } }

// FullDocumentBeforeChange makes change events carry the document before the change (update,
// delete).
func FullDocumentBeforeChange() OpOption {
	return func(o *opOptions) { o.fullDocumentBefore = true }
}

// ResumeAfter makes Watch resume after a resume token (default: from now).
func ResumeAfter(token []byte) OpOption { return func(o *opOptions) { o.resumeAfter = token } }

// ResolvedInterval sets the checkpoint interval of a change stream (default: the server's, 1 s;
// at most 60 s).
func ResolvedInterval(d time.Duration) OpOption {
	return func(o *opOptions) { o.resolvedInterval = d }
}

// Scope sets the scope of CreateSubscription: a collection, a database (collection "") or the
// whole cluster (both "", the default).
func Scope(database, collection string) OpOption {
	return func(o *opOptions) { o.scopeDatabase, o.scopeCollection = database, collection }
}

// Concurrent creates the subscription in concurrent mode with partitions partitions (0 = the
// server's default, 8): several consumers at a time, order kept per document. Without it the
// mode is single: one consumer, total order.
func Concurrent(partitions int) OpOption { return func(o *opOptions) { o.partitions = &partitions } }

// AckTimeout sets the time before an unacknowledged batch of a subscription is delivered again
// (default: the server's, 60 s).
func AckTimeout(d time.Duration) OpOption { return func(o *opOptions) { o.ackTimeout = d } }

// BatchMax sets the events per batch of a subscription (default: the server's, 4096, the
// maximum).
func BatchMax(n int) OpOption { return func(o *opOptions) { o.batchMax = n } }

// StartAfter makes CreateSubscription start after a resume token (default: from now).
func StartAfter(token []byte) OpOption { return func(o *opOptions) { o.startAfter = token } }

// Session carries the causality token between operations (protocol.md §5.2). It performs no I/O
// and is safe for concurrent use.
type Session struct {
	causal bool
	mu     sync.Mutex
	token  string
	closed atomic.Bool
}

// CausalityToken returns the largest token observed, or "" (PD-768).
func (s *Session) CausalityToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.token
}

// Close ends the session (idempotent).
func (s *Session) Close() { s.closed.Store(true) }

func (s *Session) tokenToSend() (string, error) {
	if s.closed.Load() {
		return "", closedError("the session is closed")
	}
	if !s.causal {
		return "", nil
	}
	return s.CausalityToken(), nil
}

func (s *Session) observe(trailer metadata.MD) {
	if v := trailer.Get(causalityTokenHeader); len(v) > 0 && v[0] != "" {
		s.mu.Lock()
		if newerToken(v[0], s.token) {
			s.token = v[0]
		}
		s.mu.Unlock()
	}
}

// parseToken reads a causality token "1.<wall_ns>.<logical>" as (wall, logical).
func parseToken(token string) (wall, logical uint64, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "1" {
		return 0, 0, false
	}
	w, err1 := strconv.ParseUint(parts[1], 10, 64)
	l, err2 := strconv.ParseUint(parts[2], 10, 64)
	return w, l, err1 == nil && err2 == nil
}

// newerToken reports whether token is above current (PD-768): a session keeps the largest token it
// saw, so an older answer arriving last does not move it back. A token that does not parse replaces
// only another that does not.
func newerToken(token, current string) bool {
	if current == "" {
		return true
	}
	cw, cl, cok := parseToken(current)
	if !cok {
		return true
	}
	w, l, ok := parseToken(token)
	return ok && (w > cw || (w == cw && l > cl))
}
