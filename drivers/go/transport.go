// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package rustegon

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	pb "github.com/pegostar/rustegon/drivers/go/internal/pb/rustegon/v1"
)

const (
	requestIDHeader      = "rgn-request-id"
	causalityTokenHeader = "rgn-causality-token"
	maxMessageSize       = 64 << 20
	backoffBase          = 10 * time.Millisecond
	backoffCap           = time.Second
)

// A node that cannot be reached is left aside for ejectBase, doubled at each failure in a row up
// to ejectCap (retry.yaml R9).
const (
	ejectBase = 5 * time.Second
	ejectCap  = 60 * time.Second
)

// Topology discovery (retry.yaml R10): how often, and how long a call may wait for it.
const (
	discoveryPeriod  = 60 * time.Second
	discoveryTimeout = 5 * time.Second
)

// slot is one HTTP/2 connection to one node; inFlight drives node selection.
type slot struct {
	node     *node
	conn     *grpc.ClientConn
	inFlight atomic.Int64
}

// node is one server: its ConnectionsPerEndpoint connections and whether it answers.
type node struct {
	// address is "host:port", normalized.
	address string
	slots   []*slot

	mu sync.Mutex
	// failures counts the connection failures in a row.
	failures     int
	ejectedUntil time.Time
}

func (n *node) ejected() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return time.Now().Before(n.ejectedUntil)
}

// eject leaves the node aside.
func (n *node) eject() {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	// The calls in flight when a node dies fail together: they count as one failure.
	if now.Before(n.ejectedUntil) {
		return
	}
	n.ejectedUntil = now.Add(min(ejectCap, ejectBase<<min(n.failures, 10)))
	n.failures++
}

func (n *node) reached() {
	n.mu.Lock()
	n.failures, n.ejectedUntil = 0, time.Time{}
	n.mu.Unlock()
}

func (n *node) close() {
	for _, s := range n.slots {
		_ = s.conn.Close()
	}
}

// pool holds the nodes the client knows, with their connections (dotnet-driver.md §3).
type pool struct {
	opts    []grpc.DialOption
	perNode int
	seeds   int

	mu sync.RWMutex
	// nodes are the endpoints of the settings (seeds), then the discovered nodes in use. The
	// slice is replaced, never changed: readers keep the one they got.
	nodes []*node
	// discovered holds every node discovered so far, by address. One that is no longer announced
	// keeps its connections until the client closes: transactions and cursors may live there.
	discovered map[string]*node
	closed     bool
}

func newPool(s *Settings) (*pool, error) {
	creds, err := transportCredentials(s)
	if err != nil {
		return nil, err
	}
	p := &pool{perNode: s.ConnectionsPerEndpoint, seeds: len(s.Endpoints), discovered: map[string]*node{}}
	p.opts = []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true}),
		// A failed connection reconnects with exponential backoff capped at 5 s (PD-119).
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff:           backoff.Config{BaseDelay: 100 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 5 * time.Second},
			MinConnectTimeout: s.ConnectTimeout,
		}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessageSize), grpc.MaxCallSendMsgSize(maxMessageSize)),
		grpc.WithUserAgent(DriverName + "/" + Version),
	}
	for _, e := range s.Endpoints {
		n, err := p.newNode(e)
		if err != nil {
			p.close()
			return nil, err
		}
		p.nodes = append(p.nodes, n)
	}
	return p, nil
}

func (p *pool) newNode(address string) (*node, error) {
	n := &node{address: address}
	for i := 0; i < p.perNode; i++ {
		// passthrough: the endpoint is dialled as written (no resolver-level load balancing;
		// node selection is the pool's job).
		cc, err := grpc.NewClient("passthrough:///"+address, p.opts...)
		if err != nil {
			n.close()
			return nil, argumentError("endpoint %s: %v", address, err)
		}
		n.slots = append(n.slots, &slot{node: n, conn: cc})
	}
	return n, nil
}

func transportCredentials(s *Settings) (credentials.TransportCredentials, error) {
	if !s.TLSEnabled() {
		return insecure.NewCredentials(), nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: s.TLS.ServerName}
	if s.TLS.CAFile != "" {
		pem, err := os.ReadFile(s.TLS.CAFile)
		if err != nil {
			return nil, argumentError("cannot read the TLS CA file: %v", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, argumentError("the TLS CA file holds no PEM certificate")
		}
		cfg.RootCAs = roots
	}
	if s.TLS.CertificateFile != "" {
		pair, err := tls.LoadX509KeyPair(s.TLS.CertificateFile, s.TLS.KeyFile)
		if err != nil {
			return nil, argumentError("cannot load the TLS client certificate: %v", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return credentials.NewTLS(cfg), nil
}

func (p *pool) current() []*node {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.nodes
}

// announced makes the discovered nodes in use those of addresses that are no seeds, keeping the
// ones already known with their connections (R10). What is no address is skipped.
func (p *pool) announced(addresses []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	nodes := slices.Clone(p.nodes[:p.seeds])
	for _, a := range addresses {
		a, err := normalizeEndpoint(a)
		if err != nil || slices.ContainsFunc(nodes, func(n *node) bool { return n.address == a }) {
			continue
		}
		n := p.discovered[a]
		if n == nil {
			if n, err = p.newNode(a); err != nil {
				continue
			}
			p.discovered[a] = n
		}
		nodes = append(nodes, n)
	}
	p.nodes = nodes
}

// acquire picks a connection by power of two choices on in-flight calls: one of only, else of a
// node not in unreached and preferably not ejected. The connection that just failed, and its
// whole node when elsewhere is set, are taken only when nothing else is left.
func (p *pool) acquire(only *node, unreached []*node, failed *slot, elsewhere bool) *slot {
	nodes := []*node{only}
	if only == nil {
		nodes = keepIfAny(p.current(), func(n *node) bool { return !slices.Contains(unreached, n) })
		// With every node ejected the choice is between all of them: one may be back.
		nodes = keepIfAny(nodes, func(n *node) bool { return !n.ejected() })
		if failed != nil && elsewhere {
			nodes = keepIfAny(nodes, func(n *node) bool { return n != failed.node })
		}
	}
	var candidates []*slot
	for _, n := range nodes {
		candidates = append(candidates, n.slots...)
	}
	candidates = keepIfAny(candidates, func(s *slot) bool { return s != failed })
	a, b := candidates[randInt(len(candidates))], candidates[randInt(len(candidates))]
	if b.inFlight.Load() < a.inFlight.Load() {
		a = b
	}
	a.inFlight.Add(1)
	return a
}

// keepIfAny returns the items that satisfy keep, or all of them when none does.
func keepIfAny[T any](items []T, keep func(T) bool) []T {
	if len(items) == 1 {
		return items
	}
	kept := make([]T, 0, len(items))
	for _, i := range items {
		if keep(i) {
			kept = append(kept, i)
		}
	}
	if len(kept) == 0 {
		return items
	}
	return kept
}

// others reports whether a node is left that is not in unreached.
func (p *pool) others(unreached []*node) bool {
	return slices.ContainsFunc(p.current(), func(n *node) bool { return !slices.Contains(unreached, n) })
}

// close closes the connections of every node, those no longer announced included.
func (p *pool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, n := range p.nodes {
		n.close()
	}
	for _, n := range p.discovered {
		n.close() // Closing a connection twice is harmless.
	}
}

func randInt(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// newRequestID returns a UUIDv7: time-ordered, so server logs sort by arrival.
func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	ms := uint64(time.Now().UnixMilli())
	b[0], b[1], b[2], b[3], b[4], b[5] = byte(ms>>40), byte(ms>>32), byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// opKind is the retry class of an operation (retry.yaml R7).
type opKind int

const (
	opRead opKind = iota
	opWrite
	opNoRetry
)

type callSpec struct {
	kind opKind
	// node is the node that holds the operation's transaction or cursor: no other can serve it
	// (R9). With fallback it is only the one that knows most about the operation, and any other
	// serves it when that one cannot be reached. nil: any node, chosen by load.
	node     *node
	fallback bool

	timeout time.Duration
	session *Session
}

// rpc performs one attempt on a connection; opts carry the trailer capture.
type rpc func(ctx context.Context, cc grpc.ClientConnInterface, opts ...grpc.CallOption) error

type executor struct {
	pool     *pool
	auth     *authenticator
	settings *Settings
	closed   atomic.Bool

	// discovery is held while a topology discovery runs; discoveryDue is when the next one is.
	discovery    sync.Mutex
	discoveryDue time.Time
}

func (x *executor) checkOpen() error {
	if x.closed.Load() {
		return closedError("the client is closed")
	}
	return nil
}

// backoffDelay is full jitter: uniform in [0, min(cap, base * 2^(attempt-1))] (retry.yaml R1).
func backoffDelay(attempt int) time.Duration {
	ceiling := backoffBase << max(0, attempt-1)
	if ceiling > backoffCap || ceiling <= 0 {
		ceiling = backoffCap
	}
	return time.Duration(randInt(int(ceiling/time.Millisecond)+1)) * time.Millisecond
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// attempts carries the per-operation state shared by every attempt: one request id (a resent
// write is deduplicated by the server, protocol.md §5.1) and one deadline (PD-097, R8).
type attempts struct {
	x              *executor
	spec           callSpec
	requestID      string
	deadline       time.Time
	retries        int
	reauthenticate bool

	// only is the node the next attempt must go to (nil: any).
	only *node
	// unreached are the nodes that could not be reached.
	unreached []*node
	// last is the connection of the failed attempt; elsewhere: the next one prefers another node.
	last      *slot
	elsewhere bool
	// unknown is the failure of a write that may have been applied: only its node can tell (R9).
	unknown error
}

func (x *executor) newAttempts(spec callSpec) *attempts {
	t := spec.timeout
	if t <= 0 {
		t = x.settings.OperationTimeout
	}
	return &attempts{x: x, spec: spec, requestID: newRequestID(), deadline: time.Now().Add(t), only: spec.node}
}

func (a *attempts) acquire() *slot {
	return a.x.pool.acquire(a.only, a.unreached, a.last, a.elsewhere)
}

func (a *attempts) outgoing(ctx context.Context, authorization string) (context.Context, error) {
	md := metadata.Pairs(requestIDHeader, a.requestID)
	if authorization != "" {
		md.Append("authorization", authorization)
	}
	if s := a.spec.session; s != nil {
		tok, err := s.tokenToSend()
		if err != nil {
			return nil, err
		}
		if tok != "" {
			md.Append(causalityTokenHeader, tok)
		}
	}
	return metadata.NewOutgoingContext(ctx, md), nil
}

// failed takes note of the failure of an attempt on s and returns nil when another attempt is to
// follow, after its backoff, else the error to surface (retry.yaml R1, R2, R5, R9). sent: the
// request itself was handed to the connection, not only the login before it.
func (a *attempts) failed(ctx context.Context, failure error, s *slot, authorization string, sent bool) error {
	var e *Error
	if !errors.As(failure, &e) {
		return failure
	}
	a.last = s
	switch {
	case e.unreachable:
		s.node.eject()
		if a.unknown != nil {
			// The only node that knew whether the write was applied is gone.
			return a.unknown
		}
		a.unreached = append(a.unreached, s.node)
		if (a.spec.node == nil || a.spec.fallback) && a.x.pool.others(a.unreached) && time.Now().Before(a.deadline) {
			// Nothing was sent: not a retry, whatever the operation.
			a.only = nil
			return nil
		}
		a.unreached = nil
	case e.Code == CodeNodeDraining:
		s.node.eject()
	case e.Class != ClassTimeout: // An expired deadline does not tell whether the node answers.
		s.node.reached()
	}
	if !a.retry(ctx, e, authorization, sent) {
		return failure
	}
	return nil
}

// retry decides whether e is retried and waits the backoff.
func (a *attempts) retry(ctx context.Context, e *Error, authorization string, sent bool) bool {
	if e.Code == CodeSessionExpired {
		// R5: an expired session is cured by a new login, once, outside the budget.
		if a.reauthenticate || !a.x.auth.usesSessions() {
			return false
		}
		a.reauthenticate = true
		a.x.auth.invalidate(authorization)
		return true
	}
	allowed := false
	switch a.spec.kind {
	case opRead:
		allowed = a.x.settings.RetryReads
	case opWrite:
		allowed = a.x.settings.RetryWrites
	}
	if !e.Retryable || !allowed || a.retries >= a.x.settings.MaxRetries {
		return false
	}
	a.retries++
	delay := backoffDelay(a.retries)
	if e.Class == ClassRateLimited && e.RetryAfter > delay {
		delay = e.RetryAfter
	}
	if time.Now().Add(delay).After(a.deadline) {
		return false
	}
	// Only the node of a write that may have been applied remembers its request id (R9). With a
	// single node there is no choice, and the last error is the one to surface.
	if a.spec.kind == opWrite && sent && e.mayHaveBeenApplied() && len(a.x.pool.current()) > 1 {
		a.only, a.unknown = a.last.node, e
	}
	a.elsewhere = a.only == nil
	return sleepCtx(ctx, delay) == nil
}

// unary runs a unary or fully consumed call with the retry policy.
func (x *executor) unary(ctx context.Context, spec callSpec, call rpc) error {
	_, err := x.unaryOn(ctx, spec, call)
	return err
}

// unaryOn is unary, also returning the node that answered: what the call opened lives there (R9).
func (x *executor) unaryOn(ctx context.Context, spec callSpec, call rpc) (*node, error) {
	return x.run(ctx, spec, func(ctx context.Context, cc grpc.ClientConnInterface, opts ...grpc.CallOption) (bool, error) {
		return false, call(ctx, cc, opts...)
	})
}

// attempt performs one attempt; it reports whether it delivered data before failing (R3: an
// Execute stream that already delivered a batch is not retried).
type attempt func(context.Context, grpc.ClientConnInterface, ...grpc.CallOption) (bool, error)

// run runs an operation and returns the node that answered.
func (x *executor) run(ctx context.Context, spec callSpec, call attempt) (*node, error) {
	n, err := x.runAttempts(ctx, spec, call)
	if err == nil {
		x.discover(ctx)
	}
	return n, err
}

// login logs in now, on the first node that can be reached.
func (x *executor) login(ctx context.Context) error {
	// An attempt authenticates before its call; here there is nothing to call.
	_, err := x.run(ctx, callSpec{kind: opNoRetry}, func(context.Context, grpc.ClientConnInterface, ...grpc.CallOption) (bool, error) {
		return false, nil
	})
	return err
}

// discover asks a node for the addresses the cluster announces, when it is time to (R10). It is
// not a background goroutine: the client would need one that outlives its calls, for one short
// call a minute. A failure is not reported: the nodes stay as they are until the next time.
func (x *executor) discover(ctx context.Context) {
	if !x.settings.DiscoverTopology || !x.discovery.TryLock() {
		return
	}
	defer x.discovery.Unlock()
	if time.Now().Before(x.discoveryDue) {
		return
	}
	x.discoveryDue = time.Now().Add(discoveryPeriod)
	var r *pb.GetServerInfoResponse
	_, err := x.runAttempts(ctx, callSpec{kind: opNoRetry, timeout: discoveryTimeout}, func(ctx context.Context, cc grpc.ClientConnInterface, o ...grpc.CallOption) (_ bool, err error) {
		r, err = pb.NewSessionServiceClient(cc).GetServerInfo(ctx, &pb.GetServerInfoRequest{}, o...)
		return false, err
	})
	if err == nil && len(r.GetNodeAddresses()) > 0 {
		x.pool.announced(r.GetNodeAddresses())
	}
}

func (x *executor) runAttempts(ctx context.Context, spec callSpec, call attempt) (*node, error) {
	if err := x.checkOpen(); err != nil {
		return nil, err
	}
	a := x.newAttempts(spec)
	octx, cancel := context.WithDeadline(ctx, a.deadline)
	defer cancel()
	for {
		s := a.acquire()
		authorization, err := x.auth.authorization(octx, s)
		loggedIn := err == nil
		var delivered bool
		var carrier peer.Peer
		if err == nil {
			var cctx context.Context
			cctx, err = a.outgoing(octx, authorization)
			if err == nil {
				var trailer metadata.MD
				delivered, err = call(cctx, s.conn, grpc.Trailer(&trailer), grpc.Peer(&carrier))
				if err == nil && spec.session != nil {
					spec.session.observe(trailer)
				}
			}
		}
		s.inFlight.Add(-1)
		if err == nil {
			s.node.reached()
			return s.node, nil
		}
		err = mapCallError(ctx, err, &carrier)
		if delivered {
			return nil, err
		}
		if err = a.failed(octx, err, s, authorization, loggedIn); err != nil {
			return nil, err
		}
	}
}

// consistency builds the proto read consistency of an operation from its options and the settings.
func (x *executor) consistency(level ReadConsistency, staleness time.Duration, session *Session) (*pb.ReadConsistency, error) {
	if level == ServerDefaultConsistency {
		level = x.settings.ReadConsistency
	}
	if level == ServerDefaultConsistency {
		return nil, nil
	}
	if staleness == 0 {
		staleness = x.settings.MaxStaleness
	}
	if level == BoundedStaleness && staleness <= 0 {
		return nil, argumentError("BoundedStaleness needs MaxStaleness")
	}
	if staleness < 0 {
		return nil, argumentError("MaxStaleness must be positive")
	}
	c := &pb.ReadConsistency{Level: levelOf(level)}
	bounded := c.Level == pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_BOUNDED_STALENESS ||
		c.Level == pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_FOLLOWER
	if bounded && staleness > 0 {
		ms := uint32(min(int64(^uint32(0)), int64((staleness+time.Millisecond-1)/time.Millisecond)))
		c.MaxStalenessMs = &ms
	}
	if c.Level == pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_SNAPSHOT && session != nil {
		if t := session.CausalityToken(); t != "" {
			c.At = &t
		}
	}
	return c, nil
}

// levelOf is the proto level of a read consistency (consistency.md §4: aliases are §2 levels).
func levelOf(level ReadConsistency) pb.ReadConsistencyLevel {
	switch level.level() {
	case Linearizable:
		return pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_LINEARIZABLE
	case BoundedStaleness:
		return pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_BOUNDED_STALENESS
	case SessionConsistency:
		return pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_SESSION
	case SnapshotConsistency:
		return pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_SNAPSHOT
	}
	return pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_FOLLOWER
}

func (x *executor) concern(wc WriteConcern) pb.WriteConcern {
	if wc == ServerDefaultConcern {
		wc = x.settings.WriteConcern
	}
	if wc == ServerDefaultConcern {
		wc = x.settings.ReadConsistency.aliasConcern()
	}
	switch wc {
	case Majority:
		return pb.WriteConcern_WRITE_CONCERN_MAJORITY
	case All:
		return pb.WriteConcern_WRITE_CONCERN_ALL
	}
	return pb.WriteConcern_WRITE_CONCERN_UNSPECIFIED
}

// drain reads a server stream to its end.
func drain[T any](stream interface{ Recv() (*T, error) }) ([]*T, error) {
	var out []*T
	for {
		m, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, m)
	}
}
