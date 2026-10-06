package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

type fakeVerifier struct {
	claims Claims
	err    error
}

func (f fakeVerifier) Verify(context.Context, string) (Claims, error) { return f.claims, f.err }

// recordingPool records which tags it was asked to egress as.
type recordingPool struct {
	tags [][]string
	err  error
}

func (p *recordingPool) Serve(w http.ResponseWriter, r *http.Request, tags []string) error {
	p.tags = append(p.tags, tags)
	if p.err != nil {
		return p.err
	}
	w.WriteHeader(http.StatusTeapot)
	return nil
}

func TestHandler(t *testing.T) {
	rules := []Rule{{Name: "eng", Claims: map[string][]string{"groups": {"eng"}}, Tags: []string{"tag:eng"}}}

	for _, tc := range []struct {
		name       string
		auth       string
		verifier   fakeVerifier
		poolErr    error
		wantStatus int
		wantTags   []string // nil = the pool must not be used
		wantHeader string   // substring of WWW-Authenticate
	}{
		{
			name:       "no token",
			wantStatus: http.StatusUnauthorized,
			wantHeader: `Bearer realm="tsoidc"`,
		},
		{
			name:       "not a bearer token",
			auth:       "Basic dXNlcjpwYXNz",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "token rejected",
			auth:       "Bearer x.y.z",
			verifier:   fakeVerifier{err: errors.New("unknown issuer \"https://evil.example.com\"")},
			wantStatus: http.StatusUnauthorized,
			wantHeader: `error="invalid_token"`,
		},
		{
			name:       "valid token, no rule matches",
			auth:       "Bearer x.y.z",
			verifier:   fakeVerifier{claims: Claims{"groups": []any{"sales"}}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "node unavailable",
			auth:       "Bearer x.y.z",
			verifier:   fakeVerifier{claims: Claims{"groups": []any{"eng"}}},
			poolErr:    errors.New("tag:eng not owned"),
			wantStatus: http.StatusBadGateway,
			wantTags:   []string{"tag:eng"},
		},
		{
			name:       "mapped and proxied",
			auth:       "bearer x.y.z", // scheme is case-insensitive
			verifier:   fakeVerifier{claims: Claims{"groups": []any{"eng"}}},
			wantStatus: http.StatusTeapot,
			wantTags:   []string{"tag:eng"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := &recordingPool{err: tc.poolErr}
			h := &handler{verifier: tc.verifier, rules: rules, pool: pool, log: discard}

			r := httptest.NewRequest(http.MethodGet, "/api", nil)
			if tc.auth != "" {
				r.Header.Set("Authorization", tc.auth)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)

			if w.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", w.Code, tc.wantStatus)
			}
			if got := w.Header().Get("WWW-Authenticate"); !strings.Contains(got, tc.wantHeader) {
				t.Errorf("WWW-Authenticate = %q, want it to contain %q", got, tc.wantHeader)
			}
			if tc.verifier.err != nil && strings.Contains(w.Body.String(), "issuer") {
				t.Errorf("body %q tells the caller why its token failed", w.Body.String())
			}
			switch {
			case tc.wantTags == nil && len(pool.tags) > 0:
				t.Errorf("pool used with %v, want no egress at all", pool.tags)
			case tc.wantTags != nil && !reflect.DeepEqual(pool.tags, [][]string{tc.wantTags}):
				t.Errorf("pool used with %v, want %v once", pool.tags, tc.wantTags)
			}
		})
	}
}

// The upstream identifies callers by tailnet identity, so nothing the caller sends may
// claim an identity on its behalf.
func TestReverseProxyHeaders(t *testing.T) {
	var got http.Header
	var gotHost, gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotHost, gotPath = r.Header.Clone(), r.Host, r.URL.Path
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	for _, pass := range []bool{false, true} {
		rp := newReverseProxy(u, pass, (&net.Dialer{}).DialContext, discard)
		r := httptest.NewRequest(http.MethodGet, "http://tsoidc.local/api/v1/things", nil)
		r.Header.Set("Authorization", "Bearer secret")
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		r.Header.Set("X-Forwarded-Host", "admin.internal")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("Forwarded", "for=203.0.113.7")
		r.Header.Set("X-Custom", "kept")
		rp.ServeHTTP(httptest.NewRecorder(), r)

		for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
			if v := got.Get(h); v != "" {
				t.Errorf("passAuthorization=%v: upstream got %s: %q", pass, h, v)
			}
		}
		if auth := got.Get("Authorization"); (auth != "") != pass {
			t.Errorf("passAuthorization=%v: upstream got Authorization %q", pass, auth)
		}
		if got.Get("X-Custom") != "kept" || gotHost != u.Host || gotPath != "/api/v1/things" {
			t.Errorf("passAuthorization=%v: X-Custom=%q host=%q path=%q, want other headers, the upstream host and the path kept",
				pass, got.Get("X-Custom"), gotHost, gotPath)
		}
	}
}

func TestBearer(t *testing.T) {
	for header, want := range map[string]string{
		"Bearer abc":   "abc",
		"BEARER  abc ": "abc",
		"Bearer ":      "",
		"Bearer":       "",
		"Basic abc":    "",
		"":             "",
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", header)
		got, ok := bearer(r)
		if got != want || ok != (want != "") {
			t.Errorf("bearer(%q) = %q, %v; want %q", header, got, ok, want)
		}
	}
}
