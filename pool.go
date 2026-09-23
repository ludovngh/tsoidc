package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"tailscale.com/tsnet"
)

// Pool holds one tsnet node per tag set, created on first use and closed when idle.
//
// One node per tag set is the whole trick: the tag set IS the identity the upstream
// sees, so two callers that map to the same tags are indistinguishable there (and may
// share a node), while two callers that map to different tags must not share one.
type Pool struct {
	cfg    Config
	minter *KeyMinter
	log    *slog.Logger

	mu     sync.Mutex
	nodes  map[string]*node
	closed bool
}

type node struct {
	tags  []string
	ready chan struct{} // closed once srv is up or err is set

	srv *tsnet.Server
	rp  *httputil.ReverseProxy
	err error

	mu       sync.Mutex
	lastUsed time.Time
}

func NewPool(cfg Config, log *slog.Logger) (*Pool, error) {
	p := &Pool{cfg: cfg, log: log, nodes: map[string]*node{}}
	if cfg.Tailscale.OAuthClientID != "" {
		p.minter = NewKeyMinter(cfg.Tailscale.OAuthClientID, cfg.Tailscale.OAuthClientSecret, cfg.Tailscale.Tailnet)
	}
	go p.reap()
	return p, nil
}

// Proxy returns the reverse proxy that egresses as tags, bringing the node up on first
// use. Concurrent callers for the same tags wait on one bring-up rather than racing to
// register duplicate nodes.
func (p *Pool) Proxy(ctx context.Context, tags []string) (*httputil.ReverseProxy, error) {
	key := tagKey(tags)

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, fmt.Errorf("pool closed")
	}
	n, ok := p.nodes[key]
	if !ok {
		n = &node{tags: tags, ready: make(chan struct{}), lastUsed: time.Now()}
		p.nodes[key] = n
		go p.bringUp(n, key)
	}
	p.mu.Unlock()

	select {
	case <-n.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if n.err != nil {
		return nil, n.err
	}
	n.touch()
	return n.rp, nil
}

// bringUp joins the tailnet as a node wearing exactly these tags. A failure here is
// almost always the tailnet policy: the tag has no tagOwners entry, or the OAuth client
// is not allowed to apply it. The node is dropped from the pool so the next request retries.
func (p *Pool) bringUp(n *node, key string) {
	defer close(n.ready)

	authKey := p.cfg.Tailscale.AuthKey
	if p.minter != nil {
		// A key per bring-up: single-use, ephemeral, pre-authorized, and short-lived, so
		// nothing long-lived is minted and nothing has to be revoked when a node goes away.
		k, err := p.minter.Mint(context.Background(), n.tags)
		if err != nil {
			n.err = fmt.Errorf("mint auth key for %s: %w", key, err)
			p.drop(key)
			return
		}
		authKey = k
	}

	hostname := nodeHostname(p.cfg.Tailscale.HostnamePrefix, n.tags)
	srv := &tsnet.Server{
		Hostname:  hostname,
		Dir:       filepath.Join(p.cfg.Tailscale.StateDir, hostname),
		AuthKey:   authKey,
		Ephemeral: true, // the node deregisters itself when this process lets go of it
		UserLogf: func(f string, a ...any) {
			p.log.Info("tsnet: "+strings.TrimSpace(fmt.Sprintf(f, a...)), "node", hostname)
		},
		Logf: func(string, ...any) {},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := srv.Up(ctx)
	if err != nil {
		srv.Close()
		n.err = fmt.Errorf("join tailnet as %v: %w", n.tags, err)
		p.drop(key)
		return
	}

	n.srv = srv
	n.rp = p.newProxy(srv)
	p.log.Info("node up", "node", hostname, "tags", strings.Join(n.tags, ","), "ip", firstIP(st.TailscaleIPs))
}

// newProxy builds the reverse proxy for one node. The transport is per-node and must
// stay that way: its dialer IS the identity, so a shared transport would pool
// connections across identities and hand one caller another's node.
func (p *Pool) newProxy(srv *tsnet.Server) *httputil.ReverseProxy {
	upstream := p.cfg.upstreamURL
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Host = upstream.Host
			if !p.cfg.PassAuthorization {
				r.Out.Header.Del("Authorization")
			}
			// Drop caller-supplied forwarding headers rather than passing them on: the
			// upstream's notion of who is calling comes from the tailnet, and a header it
			// might trust instead should not be attacker-settable through this hop.
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
				r.Out.Header.Del(h)
			}
		},
		Transport: &http.Transport{
			DialContext:         srv.Dial,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		},
		// Stream responses through as they arrive. SSE and other long-lived streams look
		// like a hang with the default buffering, and they are most of what this carries.
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			p.log.Error("upstream", "err", err, "path", r.URL.Path)
			http.Error(w, "upstream error", http.StatusBadGateway)
		},
	}
}

func (p *Pool) drop(key string) {
	p.mu.Lock()
	delete(p.nodes, key)
	p.mu.Unlock()
}

// reap closes nodes nobody has used for IdleTimeout. Ephemeral nodes disappear from the
// tailnet when closed, so an idle identity leaves nothing behind in the admin console.
func (p *Pool) reap() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for range t.C {
		cutoff := time.Now().Add(-p.cfg.Tailscale.IdleTimeout)
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return
		}
		for key, n := range p.nodes {
			select {
			case <-n.ready:
			default:
				continue // still coming up
			}
			if n.srv != nil && n.lastUsedAt().Before(cutoff) {
				delete(p.nodes, key)
				go func(n *node, key string) {
					n.srv.Close()
					p.log.Info("node closed (idle)", "tags", key)
				}(n, key)
			}
		}
		p.mu.Unlock()
	}
}

func (p *Pool) Nodes() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.nodes)
}

func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	nodes := p.nodes
	p.nodes = map[string]*node{}
	p.mu.Unlock()
	for _, n := range nodes {
		if n.srv != nil {
			n.srv.Close()
		}
	}
}

func (n *node) touch() {
	n.mu.Lock()
	n.lastUsed = time.Now()
	n.mu.Unlock()
}

func (n *node) lastUsedAt() time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.lastUsed
}

var notHostname = regexp.MustCompile(`[^a-z0-9-]+`)

// nodeHostname derives a stable, legal node name from the tag set, so the admin console
// shows what a node is rather than a random string.
func nodeHostname(prefix string, tags []string) string {
	name := strings.ToLower(strings.ReplaceAll(tagKey(tags), "tag:", ""))
	name = notHostname.ReplaceAllString(name, "-")
	name = strings.Trim(prefix+"-"+name, "-")
	if len(name) > 63 {
		name = name[:63]
	}
	return name
}

func firstIP[T fmt.Stringer](ips []T) string {
	if len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}
