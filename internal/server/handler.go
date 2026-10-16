package server

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ludovngh/tsoidc/internal/rules"
)

// tokenVerifier and egressPool are what the request path needs from *Verifier and
// *Pool, so it can be tested without an identity provider or a tailnet.
type (
	tokenVerifier interface {
		Verify(ctx context.Context, raw string) (rules.Claims, error)
	}
	egressPool interface {
		Serve(ctx context.Context, tags []string, use func(http.RoundTripper)) error
	}
)

// handler is the whole request path: verify, map, proxy.
type handler struct {
	host     string
	verifier tokenVerifier
	rules    []rules.Rule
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

	rule, ok := rules.Match(h.rules, claims)
	if !ok {
		http.Error(w, "no tailnet identity is mapped to this token", http.StatusForbidden)
		return decision{outcome: "no_rule", status: http.StatusForbidden, claims: claims}
	}

	sw := &statusWriter{ResponseWriter: w}
	proxy := func(rt http.RoundTripper) { h.via(rt).ServeHTTP(sw, r) }
	if err := h.pool.Serve(r.Context(), rule.Tags, proxy); err != nil {
		http.Error(w, "tailnet node unavailable", http.StatusBadGateway)
		return decision{outcome: "node_unavailable", status: http.StatusBadGateway, claims: claims, rule: &rule, err: err}
	}
	return decision{outcome: "proxied", status: sw.status(), claims: claims, rule: &rule}
}

// decision is one request's line in the request log, whatever its outcome.
type decision struct {
	outcome string // proxied, no_token, invalid_token, no_rule, node_unavailable
	status  int
	claims  rules.Claims // nil until the token is verified
	rule    *rules.Rule  // nil until a rule matches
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
