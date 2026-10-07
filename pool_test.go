package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeNodes stands in for the tailnet: each "node" answers with its tag set, and
// records how often nodes were joined and closed.
type fakeNodes struct {
	joins   atomic.Int32
	closes  atomic.Int32
	joinErr error

	// Both nil unless a test needs to hold a request or a shutdown open.
	serving   chan struct{} // receives once a request reaches the node
	unblock   chan struct{} // the node finishes the request when this is closed
	closeGate chan struct{} // Close blocks until this is closed
}

func (f *fakeNodes) join(_ context.Context, tags []string) (http.RoundTripper, io.Closer, error) {
	f.joins.Add(1)
	if f.joinErr != nil {
		return nil, nil, f.joinErr
	}
	rt := roundTripperFunc(func(*http.Request) (*http.Response, error) {
		if f.serving != nil {
			f.serving <- struct{}{}
			<-f.unblock
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tagKey(tags)))}, nil
	})
	return rt, closerFunc(func() error {
		if f.closeGate != nil {
			<-f.closeGate
		}
		f.closes.Add(1)
		return nil
	}), nil
}

type closerFunc func() error

func (c closerFunc) Close() error { return c() }

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// viaTestUpstream proxies through a node's transport the way an endpoint does.
func viaTestUpstream(t http.RoundTripper) http.Handler {
	return newReverseProxy(&url.URL{Scheme: "http", Host: "upstream.test"}, false, t, discard)
}

func newTestPool(f *fakeNodes) *Pool {
	return newPool(time.Minute, slog.New(slog.NewTextHandler(io.Discard, nil)), f.join)
}

func serve(t *testing.T, p *Pool, tags ...string) (string, error) {
	t.Helper()
	w := httptest.NewRecorder()
	err := p.Serve(w, httptest.NewRequest(http.MethodGet, "/", nil), tags, viaTestUpstream)
	return w.Body.String(), err
}

// eventually polls cond, for state that changes in a goroutine the test does not own.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestPoolOneNodePerTagSet(t *testing.T) {
	f := &fakeNodes{}
	p := newTestPool(f)
	defer p.Close()

	for _, tags := range [][]string{{"tag:a", "tag:b"}, {"tag:b", "tag:a"}, {"tag:c"}} {
		if _, err := serve(t, p, tags...); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.joins.Load(); got != 2 {
		t.Fatalf("joined %d nodes, want 2: the same tags in another order must share a node", got)
	}
	if body, _ := serve(t, p, "tag:c"); body != "tag:c" {
		t.Fatalf("tag:c was served by the node for %q", body)
	}
}

func TestPoolConcurrentCallersShareOneBringUp(t *testing.T) {
	f := &fakeNodes{}
	p := newTestPool(f)
	defer p.Close()

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { serve(t, p, "tag:a") })
	}
	wg.Wait()
	if got := f.joins.Load(); got != 1 {
		t.Fatalf("joined %d nodes, want 1", got)
	}
}

func TestPoolRetriesAFailedJoin(t *testing.T) {
	f := &fakeNodes{joinErr: errors.New("tag not owned")}
	p := newTestPool(f)
	defer p.Close()

	if _, err := serve(t, p, "tag:a"); err == nil || !strings.Contains(err.Error(), "tag not owned") {
		t.Fatalf("err = %v, want the join error", err)
	}
	f.joinErr = nil
	if _, err := serve(t, p, "tag:a"); err != nil {
		t.Fatalf("second request: %v, want a fresh join to succeed", err)
	}
	if got := f.joins.Load(); got != 2 {
		t.Fatalf("joined %d times, want 2", got)
	}
}

// A stream held open past the idle timeout last "used" its node when it started. The
// node must not be reaped under it.
func TestPoolDoesNotReapANodeServingAStream(t *testing.T) {
	f := &fakeNodes{serving: make(chan struct{}), unblock: make(chan struct{})}
	p := newTestPool(f)
	defer p.Close()

	done := make(chan error)
	go func() { _, err := serve(t, p, "tag:a"); done <- err }()
	<-f.serving

	p.reapIdle(time.Now().Add(time.Hour))
	if got := p.Nodes(); got != 1 {
		t.Fatalf("node reaped while serving a request")
	}

	close(f.unblock)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	p.reapIdle(time.Now().Add(time.Hour))
	if got := p.Nodes(); got != 0 {
		t.Fatalf("idle node not reaped once its request ended")
	}
	eventually(t, "the node to close", func() bool { return f.closes.Load() == 1 })
}

func TestPoolKeepsARecentlyUsedNode(t *testing.T) {
	f := &fakeNodes{}
	p := newTestPool(f)
	defer p.Close()

	serve(t, p, "tag:a")
	p.reapIdle(time.Now().Add(30 * time.Second)) // idle timeout is a minute
	if got := p.Nodes(); got != 1 {
		t.Fatalf("node reaped before its idle timeout")
	}
}

// A replacement node has the same hostname and state dir as the one it replaces, so it
// must not join until that one has finished shutting down.
func TestPoolWaitsForTheReapedNodeBeforeRejoining(t *testing.T) {
	f := &fakeNodes{closeGate: make(chan struct{})}
	p := newTestPool(f)
	defer p.Close()
	var once sync.Once
	releaseClose := func() { once.Do(func() { close(f.closeGate) }) }
	defer releaseClose() // runs before p.Close, which would otherwise block on the gate

	serve(t, p, "tag:a")
	p.reapIdle(time.Now().Add(time.Hour)) // the old node starts closing, and blocks there

	done := make(chan error)
	go func() { _, err := serve(t, p, "tag:a"); done <- err }()

	time.Sleep(50 * time.Millisecond)
	if got := f.joins.Load(); got != 1 {
		t.Fatalf("replacement joined while the old node was still closing")
	}

	releaseClose()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := f.joins.Load(); got != 2 {
		t.Fatalf("joined %d times, want 2", got)
	}
}

func TestPoolClose(t *testing.T) {
	f := &fakeNodes{}
	p := newTestPool(f)

	serve(t, p, "tag:a")
	serve(t, p, "tag:b")
	p.Close()
	p.Close() // idempotent

	if got := f.closes.Load(); got != 2 {
		t.Fatalf("closed %d nodes, want 2", got)
	}
	if _, err := serve(t, p, "tag:a"); !errors.Is(err, errPoolClosed) {
		t.Fatalf("err = %v, want errPoolClosed", err)
	}
}

func TestPoolCallerGivesUpWaitingForBringUp(t *testing.T) {
	gate := make(chan struct{})
	p := newPool(time.Minute, slog.New(slog.NewTextHandler(io.Discard, nil)),
		func(ctx context.Context, tags []string) (http.RoundTripper, io.Closer, error) {
			<-gate
			return nil, nil, errors.New("never mind")
		})
	defer func() { close(gate); p.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	if err := p.Serve(httptest.NewRecorder(), r, []string{"tag:a"}, viaTestUpstream); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
