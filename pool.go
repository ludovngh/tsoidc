package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

var errPoolClosed = errors.New("pool closed")

// Pool holds one node per tag set, created on first use and closed when idle.
//
// One node per tag set is the whole trick: the tag set IS the identity the upstream
// sees, so two callers that map to the same tags are indistinguishable there (and may
// share a node), while two callers that map to different tags must not share one.
type Pool struct {
	log         *slog.Logger
	idleTimeout time.Duration
	join        joinFunc
	done        chan struct{} // closed by Close; stops the reaper

	mu      sync.Mutex
	nodes   map[string]*node
	closing map[string]chan struct{} // tag set → closed once its previous node has shut down
	closed  bool
}

// joinFunc brings up a node wearing tags, returning its transport and what shuts it
// down. joinTailnet is the real one; tests substitute a fake.
type joinFunc func(ctx context.Context, tags []string) (http.RoundTripper, io.Closer, error)

type node struct {
	tags  []string
	prev  chan struct{} // closed once the previous node for these tags has shut down; nil if none
	ready chan struct{} // closed once transport and closer, or err, are set

	transport http.RoundTripper
	closer    io.Closer // set under Pool.mu, and only while the pool is open
	err       error

	// Guarded by Pool.mu.
	inFlight int
	lastUsed time.Time
}

func NewPool(cfg Config, log *slog.Logger) *Pool {
	p := newPool(cfg.IdleTimeout, log, joinTailnet(cfg, log))
	go p.reap()
	return p
}

func newPool(idleTimeout time.Duration, log *slog.Logger, join joinFunc) *Pool {
	return &Pool{
		log:         log,
		idleTimeout: idleTimeout,
		join:        join,
		done:        make(chan struct{}),
		nodes:       map[string]*node{},
		closing:     map[string]chan struct{}{},
	}
}

// Serve proxies r from the node wearing tags, through the handler via builds on that
// node's transport, bringing the node up on first use. Concurrent callers for the same
// tags wait on one bring-up rather than racing to register duplicate nodes. An error
// means nothing has been written to w.
func (p *Pool) Serve(w http.ResponseWriter, r *http.Request, tags []string, via func(http.RoundTripper) http.Handler) error {
	n, err := p.acquire(tags)
	if err != nil {
		return err
	}
	defer p.release(n)

	select {
	case <-n.ready:
	case <-r.Context().Done():
		return r.Context().Err()
	}
	if n.err != nil {
		return n.err
	}
	via(n.transport).ServeHTTP(w, r)
	return nil
}

// acquire returns the node for tags, creating it if needed, and counts the caller as in
// flight. Doing both under the lock the reaper takes means a node cannot be reaped
// between being found and being used.
func (p *Pool) acquire(tags []string) (*node, error) {
	key := tagKey(tags)

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errPoolClosed
	}
	n, ok := p.nodes[key]
	if !ok {
		n = &node{tags: tags, prev: p.closing[key], ready: make(chan struct{})}
		p.nodes[key] = n
		go p.bringUp(n, key)
	}
	n.inFlight++
	return n, nil
}

// release ends a request. A node's idle clock starts when its last request ends, not
// when it began: a stream held open for an hour has not been idle for an hour.
func (p *Pool) release(n *node) {
	p.mu.Lock()
	n.inFlight--
	n.lastUsed = time.Now()
	p.mu.Unlock()
}

// bringUp joins as a node wearing exactly these tags. On failure the node is dropped
// from the pool, so the next request retries rather than inheriting the error.
func (p *Pool) bringUp(n *node, key string) {
	defer close(n.ready)

	// A node for the same tags has the same hostname and state dir, so it must not start
	// while the previous one is still shutting down.
	if n.prev != nil {
		<-n.prev
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	transport, closer, err := p.join(ctx, n.tags)
	if err != nil {
		n.err = err
		p.drop(key, n)
		return
	}

	// Close may have run while this node was joining, and it only closes nodes that are
	// already up. Checking under the lock makes sure the node is closed one way or the other.
	p.mu.Lock()
	closed := p.closed
	if !closed {
		n.transport, n.closer = transport, closer
	}
	p.mu.Unlock()
	if closed {
		closer.Close()
		n.err = errPoolClosed
	}
}

// drop removes n from the pool, unless a newer node has already replaced it.
func (p *Pool) drop(key string, n *node) {
	p.mu.Lock()
	if p.nodes[key] == n {
		delete(p.nodes, key)
	}
	p.mu.Unlock()
}

// reap closes idle nodes once a minute until Close. Ephemeral nodes disappear from the
// tailnet when closed, so an idle identity leaves nothing behind in the admin console.
func (p *Pool) reap() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-p.done:
			return
		case now := <-t.C:
			p.reapIdle(now)
		}
	}
}

// reapIdle closes every node that is up, has no request in flight, and whose last
// request ended before now-idleTimeout.
func (p *Pool) reapIdle(now time.Time) {
	cutoff := now.Add(-p.idleTimeout)

	p.mu.Lock()
	defer p.mu.Unlock()
	for key, n := range p.nodes {
		if n.closer == nil || n.inFlight > 0 || n.lastUsed.After(cutoff) {
			continue
		}
		delete(p.nodes, key)
		closed := make(chan struct{})
		p.closing[key] = closed
		go p.shutdown(key, n, closed)
	}
}

func (p *Pool) shutdown(key string, n *node, closed chan struct{}) {
	n.closer.Close()
	p.log.Info("node closed (idle)", "tags", key)

	p.mu.Lock()
	if p.closing[key] == closed {
		delete(p.closing, key)
	}
	p.mu.Unlock()
	close(closed)
}

func (p *Pool) Nodes() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.nodes)
}

func (p *Pool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.done)
	nodes := p.nodes
	p.nodes = map[string]*node{}
	p.mu.Unlock()

	// No closer is set after closed is, so reading them without the lock is safe.
	for _, n := range nodes {
		if n.closer != nil {
			n.closer.Close()
		}
	}
}
