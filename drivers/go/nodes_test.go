// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package rustegon

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/connectivity"

	"github.com/pegostar/rustegon/drivers/go/rdoc"
)

// Several nodes (retry.yaml R9 and R10, DEC-066, DEC-067): what its scenarios do not reach.

func fakeNodes(t *testing.T, n int, script *ymap) *fakeServer {
	t.Helper()
	f, err := startFake(script, n)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.stop)
	return f
}

// fakeClient has one connection per node and an API key, unless opts say otherwise.
func fakeClient(t *testing.T, endpoints []string, opts ...Option) *Client {
	t.Helper()
	c, err := New(append([]Option{WithEndpoints(endpoints...), WithCredential(APIKeyCredential("rgn_fake_key")),
		WithDefaultDatabase("fake"), WithConnectionsPerEndpoint(1), WithDiscoverTopology(false)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

// R9: the wait of a node that cannot be reached doubles from 5 s to 60 s, once per outage however
// many calls fail with it, and an answer ends it.
func TestFrDrv007UnreachableNodeIsLeftAsideLongerEachTime(t *testing.T) {
	n := &node{}
	for _, want := range []time.Duration{5, 10, 20, 40, 60, 60} {
		n.eject()
		n.eject()
		if left := time.Until(n.ejectedUntil); left > want*time.Second || left < (want-1)*time.Second {
			t.Fatalf("left aside for %v, expected %d s", left, want)
		}
		n.ejectedUntil = time.Now()
	}
	n.reached()
	if n.ejected() || n.failures != 0 {
		t.Fatalf("after an answer: ejected %v, %d failures", n.ejected(), n.failures)
	}
}

// R9: when the node of a write whose answer was lost is gone, no other node is asked and the
// caller sees the first error, whose outcome is unknown.
func TestFrDrv007LostWriteIsNotSentElsewhereWhenItsNodeIsGone(t *testing.T) {
	f := fakeNodes(t, 3, nil)
	f.killOn = "DocumentService.Insert"
	c := fakeClient(t, f.addrs, WithMaxRetries(3))
	_, err := c.Database("").Collection("c").InsertOne(t.Context(), rdoc.Document{{Name: "_id", Value: 1}})
	var e *Error
	if !errors.As(err, &e) || e.Code != CodeUnavailable {
		t.Fatalf("lost write: %v", err)
	}
	if e.unreachable || strings.Contains(e.Message, "dial") {
		t.Fatalf("the error of the retry was surfaced, not the first one: %v", err)
	}
	if calls := f.callsOf("DocumentService.Insert"); len(calls) != 1 {
		t.Fatalf("the write was sent %d times", len(calls))
	}
	lost := f.callsOf("DocumentService.Insert")[0].node
	for _, n := range c.pool.current() {
		if n.ejected() != (n.address == f.addrs[lost]) {
			t.Fatalf("node %s ejected: %v", n.address, n.ejected())
		}
	}
}

// R6, R9: a commit lost with its node is an unknown outcome, never a retryable error, and the
// other nodes tell what became of it.
func TestFrDrv007CommitLostWithItsNodeIsResolvedElsewhere(t *testing.T) {
	f := fakeNodes(t, 3, nil)
	f.killOn = "TransactionService.Commit"
	c := fakeClient(t, f.addrs)
	runs := 0
	err := c.WithTransaction(t.Context(), func(ctx context.Context, tx *Transaction) error {
		runs++
		_, err := tx.Collection("c").InsertOne(ctx, rdoc.Document{{Name: "_id", Value: 1}})
		return err
	})
	if err != nil || runs != 1 {
		t.Fatalf("%v, the callback ran %d times", err, runs)
	}
	commits, status := f.callsOf("TransactionService.Commit"), f.callsOf("TransactionService.Status")
	if len(commits) != 1 || len(status) != 1 || commits[0].node == status[0].node {
		t.Fatalf("commits %+v, status %+v", commits, status)
	}
}

// R9: the callers of a shared login that found its node down do not blame their own node for it.
func TestFrDrv007SharedLoginOnADeadNodeDoesNotFailTheOthers(t *testing.T) {
	f := fakeNodes(t, 1, nil)
	endpoints := slices.Clone(f.addrs)
	for range 2 {
		address, release, err := deadEndpoint()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
		endpoints = append(endpoints, address)
	}
	c := fakeClient(t, endpoints, WithCredential(ScramCredential(fakeScramUser, fakeScramPassword)), WithMaxRetries(0))
	ctx := t.Context()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := c.Ping(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if c.pool.current()[0].ejected() {
		t.Error("the live node was ejected")
	}
}

// R10: the endpoints of the settings stay, discovered nodes keep their connections while they are
// announced, and one that is not any more stays usable until the client closes.
func TestFrDrv007AnnouncedNodesComeAndGoAndTheSeedsStay(t *testing.T) {
	c := fakeClient(t, []string{"a:1"})
	announce := func(want []string, addresses ...string) []*node {
		t.Helper()
		c.pool.announced(addresses)
		var got []string
		for _, n := range c.pool.current() {
			got = append(got, n.address)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("nodes %v, expected %v", got, want)
		}
		return c.pool.current()
	}
	first := announce([]string{"a:1", "b:1", "c:1"}, "A:1", "b:1", "no address:", "c:1", "b:1")
	second := announce([]string{"a:1", "c:1", "d:1"}, "c:1", "d:1")
	if first[0] != second[0] || first[2] != second[1] {
		t.Fatal("a node still announced was replaced")
	}
	gone := first[1]
	if s := c.pool.acquire(gone, nil, nil, false); s.node != gone || s.conn.GetState() == connectivity.Shutdown {
		t.Fatal("a node no longer announced cannot serve the transactions it holds")
	}
	if third := announce([]string{"a:1", "b:1"}, "b:1"); third[1] != gone {
		t.Fatal("a node announced again was opened twice")
	}
	_ = c.Close(context.Background())
	for _, n := range append(first, second...) {
		if n.slots[0].conn.GetState() != connectivity.Shutdown {
			t.Fatalf("the connection to %s outlives the client", n.address)
		}
	}
	announce([]string{"a:1", "b:1"}, "e:1") // Too late: it would open connections nobody closes.
}

// R10: a discovery that fails costs the caller nothing and is not repeated by the next call.
func TestFrDrv007FailedDiscoveryIsNotReported(t *testing.T) {
	failure := &ymap{keys: []string{"transport"}, vals: map[string]any{"transport": "UNAVAILABLE"}}
	f := fakeNodes(t, 1, &ymap{keys: []string{"SessionService.GetServerInfo"},
		vals: map[string]any{"SessionService.GetServerInfo": []any{failure}}})
	c := fakeClient(t, f.addrs, WithDiscoverTopology(true))
	for range 3 {
		if err := c.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(f.callsOf("SessionService.GetServerInfo")); n != 1 {
		t.Fatalf("%d discoveries", n)
	}
}
