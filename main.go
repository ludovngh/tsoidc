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
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	cfgPath := flag.String("config", "tsoidc.yaml", "path to the config file")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := LoadConfig(*cfgPath)
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	verifier, err := NewVerifier(ctx, cfg.Issuers)
	if err != nil {
		log.Error("oidc discovery", "err", err)
		os.Exit(1)
	}

	pool, err := NewPool(cfg, log)
	if err != nil {
		log.Error("tailscale", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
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
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}

// handler is the whole request path: verify, map, proxy.
type handler struct {
	verifier *Verifier
	rules    []Rule
	pool     *Pool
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

	proxy, err := h.pool.Proxy(r.Context(), rule.Tags)
	if err != nil {
		// Almost always the tailnet policy not owning the tag, or the OAuth client not
		// being allowed to apply it. Loud, because it is a misconfiguration, not a caller error.
		h.log.Error("node unavailable", "tags", rule.Tags, "err", err)
		http.Error(w, "tailnet node unavailable", http.StatusBadGateway)
		return
	}

	h.log.Info("proxy",
		"sub", claims.String("sub"), "iss", claims.String("iss"),
		"rule", rule.Name, "tags", strings.Join(rule.Tags, ","),
		"method", r.Method, "path", r.URL.Path, "setup_ms", time.Since(start).Milliseconds())

	proxy.ServeHTTP(w, r)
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
