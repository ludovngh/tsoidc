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
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// healthPath is under a prefix no sane upstream uses, so the health check never shadows
// one of the upstream's own paths.
const healthPath = "/.tsoidc/healthz"

func main() {
	cfg, logJSON, err := parseArgs(os.Args[1:], os.Getenv, os.Stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		os.Exit(0)
	case errors.Is(err, errUsage):
		os.Exit(2)
	case err != nil:
		fmt.Fprintln(os.Stderr, "tsoidc:", err)
		os.Exit(2)
	}

	log := newLogger(logJSON)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, log); err != nil {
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

// run serves until ctx is cancelled.
func run(ctx context.Context, cfg Config, log *slog.Logger) error {
	verifier, err := NewVerifier(ctx, cfg.Issuers)
	if err != nil {
		return fmt.Errorf("oidc discovery: %w", err)
	}

	pool := NewPool(cfg, log)
	defer pool.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+healthPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "nodes": pool.Nodes()})
	})
	mux.Handle("/", &handler{verifier: verifier, rules: cfg.Rules, pool: pool, log: log})

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()

	log.Info("listening", "addr", cfg.Listen, "upstream", cfg.Upstream, "rules", len(cfg.Rules))
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// tokenVerifier and egressPool are what the request path needs from *Verifier and
// *Pool, so it can be tested without an identity provider or a tailnet.
type (
	tokenVerifier interface {
		Verify(ctx context.Context, raw string) (Claims, error)
	}
	egressPool interface {
		Serve(w http.ResponseWriter, r *http.Request, tags []string) error
	}
)

// handler is the whole request path: verify, map, proxy.
type handler struct {
	verifier tokenVerifier
	rules    []Rule
	pool     egressPool
	log      *slog.Logger
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	raw, ok := bearer(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tsoidc"`)
		http.Error(w, "missing bearer token", http.StatusUnauthorized)
		return
	}

	claims, err := h.verifier.Verify(r.Context(), raw)
	if err != nil {
		// Deliberately terse to the caller, detailed in the log: a verification error
		// distinguishes "unknown issuer" from "bad signature" for an attacker otherwise.
		h.log.Warn("token rejected", "err", err, "path", r.URL.Path)
		w.Header().Set("WWW-Authenticate", `Bearer realm="tsoidc", error="invalid_token"`)
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}

	rule, ok := Match(h.rules, claims)
	if !ok {
		// No rule matched. There is no default identity on purpose — an unmapped caller
		// has no tailnet identity to borrow, and inventing one would be the bug.
		h.log.Warn("no rule matched", "sub", claims.String("sub"), "iss", claims.String("iss"))
		http.Error(w, "no tailnet identity is mapped to this token", http.StatusForbidden)
		return
	}

	who := []any{
		"sub", claims.String("sub"), "iss", claims.String("iss"),
		"rule", rule.Name, "tags", strings.Join(rule.Tags, ","),
		"method", r.Method, "path", r.URL.Path,
	}
	if err := h.pool.Serve(w, r, rule.Tags); err != nil {
		// Almost always the tailnet policy not owning the tag, or the OAuth client not
		// being allowed to apply it. Loud, because it is a misconfiguration, not a caller error.
		h.log.Error("node unavailable", append(who, "err", err)...)
		http.Error(w, "tailnet node unavailable", http.StatusBadGateway)
		return
	}
	h.log.Info("proxied", append(who, "ms", time.Since(start).Milliseconds())...)
}

// bearer pulls the token out of the Authorization header, case-insensitively on the scheme.
func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(h[7:])
	return tok, tok != ""
}
