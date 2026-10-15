// Package pool keeps one tailnet node per tag set: bring-up on first use, in-flight
// counting, and closing nodes once idle.
package pool

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/ludovngh/tsoidc/internal/rules"
)

var errPoolClosed = errors.New("pool closed")

// Pool holds one node per tag set: callers with different tags never share a node.
type Pool struct {
	log         *slog.Logger
	idleTimeout time.Duration
	join        JoinFunc
	done        chan struct{} // closed by Close; stops the reaper

	mu      sync.Mutex
	nodes   map[string]*node
	closing map[string]chan struct{} // tag set → closed once its previous node has shut down
	closed  bool
}

// JoinFunc brings up a node wearing tags, returning its transport and what shuts it
// down. tailnet.Join is the real one; tests substitute a fake.
type JoinFunc func(ctx context.Context, tags []string) (http.RoundTripper, io.Closer, error)

type node struct {
	ready chan struct{} // closed once transport and closer, or err, are set

	transport http.RoundTripper
	closer    io.Closer // set under Pool.mu, and only while the pool is open
	err       error

	// Guarded by Pool.mu.
	inFlight int
	lastUsed time.Time
}

// New returns a pool that joins nodes with join and closes them once idle for idleTimeout.
func New(idleTimeout time.Duration, join JoinFunc, log *slog.Logger) *Pool {
	p := newPool(idleTimeout, join, log)
	go p.reap()
	return p
}

func newPool(idleTimeout time.Duration, join JoinFunc, log *slog.Logger) *Pool {
	return &Pool{
		log:         log,
		idleTimeout: idleTimeout,
		join:        join,
		done:        make(chan struct{}),
		nodes:       map[string]*node{},
		closing:     map[string]chan struct{}{},
	}
}

// Serve calls use with the transport of the node wearing tags, bringing the node up on
// first use. Concurrent callers for the same tags wait on one bring-up rather than
// racing to register duplicate nodes. An error means use was not called.
func (p *Pool) Serve(ctx context.Context, tags []string, use func(http.RoundTripper)) error {
	n, err := p.acquire(tags)
	if err != nil {
		return err
	}
	defer p.release(n)

	select {
	case <-n.ready:
	case <-ctx.Done():
		return ctx.Err()
	}
	if n.err != nil {
		return n.err
	}
	use(n.transport)
	return nil
}

// acquire returns the node for tags, creating it if needed, and counts the caller as in
// flight. Doing both under the lock the reaper takes means a node cannot be reaped
// between being found and being used.
func (p *Pool) acquire(tags []string) (*node, error) {
	key := rules.TagKey(tags)

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errPoolClosed
	}
	n, ok := p.nodes[key]
	if !ok {
		n = &node{ready: make(chan struct{})}
		p.nodes[key] = n
		go p.bringUp(n, key, tags, p.closing[key])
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
//
// prev, if not nil, is closed once the previous node for these tags has shut down. That
// node has the same hostname and state dir, so this one must not start before then.
func (p *Pool) bringUp(n *node, key string, tags []string, prev <-chan struct{}) {
	defer close(n.ready)
	if prev != nil {
		<-prev
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	transport, closer, err := p.join(ctx, tags)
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

// Nodes is how many nodes are up or coming up.
func (p *Pool) Nodes() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.nodes)
}

// Close closes every node and refuses new requests. It is safe to call twice.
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
