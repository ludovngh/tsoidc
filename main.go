// Command tsoidc bridges OIDC-authenticated HTTP callers onto a Tailscale tailnet.
//
// A caller presents an OIDC bearer token. tsoidc verifies it, maps its claims to a
// tailnet tag set, and proxies the request to the configured upstream from a tsnet
// node wearing exactly those tags — so the upstream sees a tailnet peer whose identity
// its ACL can address, while the token itself never leaves this process.
//
// The asymmetry that shapes everything here: a tailnet identity belongs to a NODE, not
// to a request. There is no header to set and nothing to sign. So the only lever a
// bridge has is which node a request egresses from, and mapping N callers onto M
// identities means running M nodes. tsnet makes that cheap enough to do per identity
// class in one process.
package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// version is set at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

// healthPath is under a prefix no sane upstream uses, so the health check never shadows
// one of the upstream's own paths.
const healthPath = "/.tsoidc/healthz"

func main() {
	cfg, opts, err := parseArgs(os.Args[1:], os.Getenv, os.Stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		os.Exit(0)
	case errors.Is(err, errUsage):
		os.Exit(2)
	case err != nil:
		fmt.Fprintln(os.Stderr, "tsoidc:", err)
		os.Exit(2)
	case opts.version:
		fmt.Println(version)
		os.Exit(0)
	case opts.check:
		fmt.Printf("ok: %d endpoint(s), config %s\n", len(cfg.endpoints()), configVersion(cfg))
		os.Exit(0)
	}

	log := newLogger(opts.logJSON)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reload := func() (Config, error) {
		cfg, _, err := parseArgs(os.Args[1:], os.Getenv, io.Discard)
		return cfg, err
	}
	if err := run(ctx, cfg, reload, log); err != nil {
		log.Error("exiting", "err", err)
		os.Exit(1)
	}
}

func newLogger(asJSON bool) *slog.Logger {
	if asJSON {
		return slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, nil))
}

// run serves until ctx is cancelled, reloading the config on SIGHUP.
func run(ctx context.Context, cfg Config, reload func() (Config, error), log *slog.Logger) error {
	pool := NewPool(cfg, log)
	defer pool.Close()

	s := &server{pool: pool, log: log, newVerifier: newOIDCVerifier}
	if err := s.apply(ctx, cfg); err != nil {
		return err
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go s.reloadOn(ctx, hup, reload)

	health := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "version": version, "nodes": pool.Nodes(), "config": s.version()})
	}
	return serveAll(ctx, listenAddrs(cfg), func(addr string) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET "+healthPath, health)
		mux.Handle("/", s.on(addr))
		return mux
	}, log)
}

// serveAll runs one HTTP server per address until ctx is cancelled or one of them fails.
// Every address is bound before any serves, so a port in use fails startup outright.
func serveAll(ctx context.Context, addrs []string, handler func(addr string) http.Handler, log *slog.Logger) error {
	var lns []net.Listener
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, l := range lns {
				l.Close()
			}
			return err
		}
		lns = append(lns, ln)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, len(lns))
	for i, ln := range lns {
		srv := &http.Server{Handler: handler(addrs[i]), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			<-ctx.Done()
			shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			srv.Shutdown(shutdown)
		}()
		go func() { errs <- srv.Serve(ln) }()
		log.Info("listening", "addr", addrs[i], "version", version)
	}

	var first error
	for range lns {
		if err := <-errs; !errors.Is(err, http.ErrServerClosed) && first == nil {
			first = err
			cancel()
		}
	}
	return first
}

// server serves the endpoints currently in force. A reload swaps them whole, so a
// request sees the old endpoints or the new ones, never a mix.
type server struct {
	pool        egressPool
	log         *slog.Logger
	newVerifier func(context.Context, []IssuerConfig) (tokenVerifier, error)
	current     atomic.Pointer[inForce]
}

type inForce struct {
	cfg     Config
	routers map[string]endpointRouter // by listen address
	version string
}

// on serves the endpoints in force on addr. A restart-only listener set means every
// config that can be in force has a router for each address being served.
func (s *server) on(addr string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		router, ok := s.current.Load().routers[addr]
		if !ok {
			http.NotFound(w, r)
			return
		}
		router.ServeHTTP(w, r)
	})
}

// version identifies the config in force, so whoever sent SIGHUP can tell from the
// health check whether the new config took.
func (s *server) version() string { return s.current.Load().version }

// apply puts cfg in force. On error the config already in force stays: a bad edit
// should not take the bridge down, and the unchanged version says it did not take.
func (s *server) apply(ctx context.Context, cfg Config) error {
	if cur := s.current.Load(); cur != nil {
		if changed := restartOnly(cur.cfg, cfg); len(changed) > 0 {
			return fmt.Errorf("%s cannot change without a restart", strings.Join(changed, ", "))
		}
	}
	routers := map[string]endpointRouter{}
	for addr, endpoints := range cfg.listeners() {
		router, err := newEndpointRouter(ctx, endpoints, s.pool, s.newVerifier, s.log)
		if err != nil {
			return err
		}
		routers[addr] = router
	}
	s.current.Store(&inForce{cfg: cfg, routers: routers, version: configVersion(cfg)})
	return nil
}

func (s *server) reloadOn(ctx context.Context, hup <-chan os.Signal, load func() (Config, error)) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
		}
		cfg, err := load()
		if err == nil {
			err = s.apply(ctx, cfg)
		}
		if err != nil {
			s.log.Error("reload failed; the previous config stays in force", "err", err, "config", s.version())
			continue
		}
		s.log.Info("config reloaded", "config", s.version())
	}
}

// restartOnly names what a reload cannot change: the addresses listened on, and what
// every node was brought up with.
func restartOnly(old, next Config) []string {
	var changed []string
	for _, f := range []struct {
		name string
		same bool
	}{
		{"listen", slices.Equal(listenAddrs(old), listenAddrs(next))},
		{"stateDir", old.StateDir == next.StateDir},
		{"hostnamePrefix", old.HostnamePrefix == next.HostnamePrefix},
		{"idleTimeout", old.IdleTimeout == next.IdleTimeout},
		{"the Tailscale credential", old.AuthKey == next.AuthKey},
	} {
		if !f.same {
			changed = append(changed, f.name)
		}
	}
	return changed
}

func listenAddrs(cfg Config) []string { return slices.Sorted(maps.Keys(cfg.listeners())) }

// configVersion is a short hash of the endpoints, the part of the config a reload changes.
func configVersion(cfg Config) string {
	b, _ := json.Marshal(cfg.endpoints())
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

func newOIDCVerifier(ctx context.Context, issuers []IssuerConfig) (tokenVerifier, error) {
	v, err := NewVerifier(ctx, issuers)
	if err != nil {
		return nil, err
	}
	return v, nil
}

// endpointRouter sends a request to the endpoint for its Host. A top-level config is one
// endpoint under anyHost and answers on every Host; with endpoints, an unknown Host is a
// 404, never a fallback.
type endpointRouter map[string]http.Handler

const anyHost = ""

func newEndpointRouter(ctx context.Context, endpoints []Endpoint, pool egressPool, newVerifier func(context.Context, []IssuerConfig) (tokenVerifier, error), log *slog.Logger) (endpointRouter, error) {
	router := endpointRouter{}
	for _, ep := range endpoints {
		verifier, err := newVerifier(ctx, ep.Issuers)
		if err != nil {
			return nil, fmt.Errorf("oidc discovery: %w", err)
		}
		router[ep.Host] = &handler{
			host:     ep.Host,
			verifier: verifier,
			rules:    ep.Rules,
			pool:     pool,
			via:      ep.proxy(log),
			log:      log,
		}
		log.Info("endpoint", "host", cmp.Or(ep.Host, "*"), "upstream", ep.Upstream, "rules", len(ep.Rules))
	}
	return router, nil
}

func (er endpointRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h, ok := er[anyHost]
	if !ok {
		h, ok = er[requestHost(r)]
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	h.ServeHTTP(w, r)
}

// requestHost is the request's Host, lowercased and without a port.
func requestHost(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// tokenVerifier and egressPool are what the request path needs from *Verifier and
// *Pool, so it can be tested without an identity provider or a tailnet.
type (
	tokenVerifier interface {
		Verify(ctx context.Context, raw string) (Claims, error)
	}
	egressPool interface {
		Serve(w http.ResponseWriter, r *http.Request, tags []string, via func(http.RoundTripper) http.Handler) error
	}
)

// handler is the whole request path: verify, map, proxy.
type handler struct {
	host     string
	verifier tokenVerifier
	rules    []Rule
	pool     egressPool
	via      func(http.RoundTripper) http.Handler
	log      *slog.Logger
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	d := h.decide(w, r)
	attrs := append([]any{
		"host", h.host, "method", r.Method, "path", r.URL.Path,
		"outcome", d.outcome, "status", d.status, "ms", time.Since(start).Milliseconds(),
	}, d.attrs()...)
	h.log.Log(r.Context(), d.level(), "request", attrs...)
}

// decide verifies, maps and proxies, and reports what happened for the request log.
func (h *handler) decide(w http.ResponseWriter, r *http.Request) decision {
	raw, ok := bearer(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tsoidc"`)
		http.Error(w, "missing bearer token", http.StatusUnauthorized)
		return decision{outcome: "no_token", status: http.StatusUnauthorized}
	}

	claims, err := h.verifier.Verify(r.Context(), raw)
	if err != nil {
		// Deliberately terse to the caller, detailed in the log: a verification error
		// distinguishes "unknown issuer" from "bad signature" for an attacker otherwise.
		w.Header().Set("WWW-Authenticate", `Bearer realm="tsoidc", error="invalid_token"`)
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return decision{outcome: "invalid_token", status: http.StatusUnauthorized, err: err}
	}

	rule, ok := Match(h.rules, claims)
	if !ok {
		// No rule matched. There is no default identity on purpose — an unmapped caller
		// has no tailnet identity to borrow, and inventing one would be the bug.
		http.Error(w, "no tailnet identity is mapped to this token", http.StatusForbidden)
		return decision{outcome: "no_rule", status: http.StatusForbidden, claims: claims}
	}

	sw := &statusWriter{ResponseWriter: w}
	if err := h.pool.Serve(sw, r, rule.Tags, h.via); err != nil {
		// Almost always the tailnet policy not owning the tag, or the OAuth client not
		// being allowed to apply it. Loud, because it is a misconfiguration, not a caller error.
		http.Error(w, "tailnet node unavailable", http.StatusBadGateway)
		return decision{outcome: "node_unavailable", status: http.StatusBadGateway, claims: claims, rule: &rule, err: err}
	}
	return decision{outcome: "proxied", status: sw.status(), claims: claims, rule: &rule}
}

// decision is one request's line in the request log, whatever its outcome.
type decision struct {
	outcome string // proxied, no_token, invalid_token, no_rule, node_unavailable
	status  int
	claims  Claims // nil until the token is verified
	rule    *Rule  // nil until a rule matches
	err     error
}

func (d decision) level() slog.Level {
	switch d.outcome {
	case "proxied", "no_token":
		return slog.LevelInfo
	case "node_unavailable":
		return slog.LevelError
	default:
		return slog.LevelWarn
	}
}

func (d decision) attrs() []any {
	var out []any
	if d.claims != nil {
		out = append(out, "sub", d.claims.String("sub"), "iss", d.claims.String("iss"))
	}
	if d.rule != nil {
		out = append(out, "rule", d.rule.Name, "tags", strings.Join(d.rule.Tags, ","))
	}
	if d.err != nil {
		out = append(out, "err", d.err)
	}
	return out
}

// statusWriter records the status the upstream answered with. Unwrap keeps flushing and
// hijacking working through it: streams and protocol upgrades depend on both.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.code == 0 {
		s.code = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusWriter) status() int { return cmp.Or(s.code, http.StatusOK) }

// bearer pulls the token out of the Authorization header, case-insensitively on the scheme.
func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(h[7:])
	return tok, tok != ""
}
