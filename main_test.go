package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

func (p *recordingPool) Serve(w http.ResponseWriter, r *http.Request, tags []string, _ func(http.RoundTripper) http.Handler) error {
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
		wantLog    string   // the request log line's outcome
	}{
		{
			name:       "no token",
			wantStatus: http.StatusUnauthorized,
			wantHeader: `Bearer realm="tsoidc"`,
			wantLog:    "no_token",
		},
		{
			name:       "not a bearer token",
			auth:       "Basic dXNlcjpwYXNz",
			wantStatus: http.StatusUnauthorized,
			wantLog:    "no_token",
		},
		{
			name:       "token rejected",
			auth:       "Bearer x.y.z",
			verifier:   fakeVerifier{err: errors.New("unknown issuer \"https://evil.example.com\"")},
			wantStatus: http.StatusUnauthorized,
			wantHeader: `error="invalid_token"`,
			wantLog:    "invalid_token",
		},
		{
			name:       "valid token, no rule matches",
			auth:       "Bearer x.y.z",
			verifier:   fakeVerifier{claims: Claims{"groups": []any{"sales"}}},
			wantStatus: http.StatusForbidden,
			wantLog:    "no_rule",
		},
		{
			name:       "node unavailable",
			auth:       "Bearer x.y.z",
			verifier:   fakeVerifier{claims: Claims{"groups": []any{"eng"}}},
			poolErr:    errors.New("tag:eng not owned"),
			wantStatus: http.StatusBadGateway,
			wantTags:   []string{"tag:eng"},
			wantLog:    "node_unavailable",
		},
		{
			name:       "mapped and proxied",
			auth:       "bearer x.y.z", // scheme is case-insensitive
			verifier:   fakeVerifier{claims: Claims{"groups": []any{"eng"}}},
			wantStatus: http.StatusTeapot,
			wantTags:   []string{"tag:eng"},
			wantLog:    "proxied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := &recordingPool{err: tc.poolErr}
			var logged bytes.Buffer
			h := &handler{verifier: tc.verifier, rules: rules, pool: pool, log: slog.New(slog.NewJSONHandler(&logged, nil))}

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

			var line struct {
				Msg, Outcome, Err string
				Status            int
			}
			if err := json.Unmarshal(logged.Bytes(), &line); err != nil {
				t.Fatalf("want exactly one JSON log line, got %q: %v", logged.String(), err)
			}
			if line.Msg != "request" || line.Outcome != tc.wantLog || line.Status != w.Code {
				t.Errorf("logged %+v, want outcome %q and status %d", line, tc.wantLog, w.Code)
			}
			if tc.verifier.err != nil && !strings.Contains(line.Err, "issuer") {
				t.Errorf("log err = %q, want the verification detail the caller does not get", line.Err)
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
		rp := newReverseProxy(u, pass, newTransport((&net.Dialer{}).DialContext), discard)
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

// Endpoints sharing a tag set share one node, yet each reaches its own upstream; a Host
// no endpoint claims reaches nothing.
func TestEndpointRouter(t *testing.T) {
	upstream := func(name string) *url.URL {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, name) }))
		t.Cleanup(srv.Close)
		u, _ := url.Parse(srv.URL)
		return u
	}
	var joins atomic.Int32
	pool := newPool(time.Minute, discard, func(context.Context, []string) (http.RoundTripper, io.Closer, error) {
		joins.Add(1)
		return newTransport((&net.Dialer{}).DialContext), closerFunc(func() error { return nil }), nil
	})
	defer pool.Close()

	rules := []Rule{{Name: "eng", Claims: map[string][]string{"groups": {"eng"}}, Tags: []string{"tag:eng"}}}
	eng := fakeVerifier{claims: Claims{"groups": []any{"eng"}}}
	endpoint := func(host string, v tokenVerifier, up *url.URL) http.Handler {
		return &handler{host: host, verifier: v, rules: rules, pool: pool, via: Endpoint{upstreamURL: up}.proxy(discard), log: discard}
	}
	router := endpointRouter{
		"a.example.com": endpoint("a.example.com", eng, upstream("a")),
		"b.example.com": endpoint("b.example.com", eng, upstream("b")),
		"c.example.com": endpoint("c.example.com", fakeVerifier{err: errors.New("audience is a.example.com")}, upstream("c")),
	}

	for _, tc := range []struct {
		host       string
		wantStatus int
		wantBody   string
	}{
		{"a.example.com", http.StatusOK, "a"},
		{"B.Example.com:8443", http.StatusOK, "b"},
		{"c.example.com", http.StatusUnauthorized, ""},
		{"d.example.com", http.StatusNotFound, ""},
		{"", http.StatusNotFound, ""},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = tc.host
		r.Header.Set("Authorization", "Bearer x.y.z")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != tc.wantStatus || (tc.wantBody != "" && w.Body.String() != tc.wantBody) {
			t.Errorf("Host %q: %d %q, want %d %q", tc.host, w.Code, w.Body.String(), tc.wantStatus, tc.wantBody)
		}
	}
	if n := joins.Load(); n != 1 {
		t.Errorf("joined %d nodes for one tag set across endpoints, want 1", n)
	}
}

// An endpoint on its own listener answers there and nowhere else, and the endpoints on
// the main listener do not answer on its: a firewall in front of one port then decides
// who reaches that endpoint, whatever Host the caller sends.
func TestEndpointOnItsOwnListener(t *testing.T) {
	cfg := defaultConfig()
	cfg.Listen = ":8080"
	cfg.AuthKey = oauthSecret
	for _, ep := range []struct{ host, listen string }{{"api.example.com", ""}, {"mcp.example.com", ":8081"}} {
		cfg.Endpoints = append(cfg.Endpoints, Endpoint{
			Host: ep.host, Listen: ep.listen, Upstream: "http://up.ts.net",
			Issuers: []IssuerConfig{{Issuer: "https://idp.example.com", Audiences: []string{ep.host}}},
			Rules:   []Rule{{Name: "eng", Claims: map[string][]string{"groups": {"eng"}}, Tags: []string{"tag:eng"}}},
		})
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	var none error
	s, _ := newTestServer(t, cfg, &none)

	for _, tc := range []struct {
		listen, host string
		want         int
	}{
		{":8080", "api.example.com", http.StatusTeapot},
		{":8080", "mcp.example.com", http.StatusNotFound},
		{":8081", "mcp.example.com", http.StatusTeapot},
		{":8081", "api.example.com", http.StatusNotFound},
		{":9999", "mcp.example.com", http.StatusNotFound},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = tc.host
		r.Header.Set("Authorization", "Bearer x.y.z")
		w := httptest.NewRecorder()
		s.on(tc.listen).ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s on %s: %d, want %d", tc.host, tc.listen, w.Code, tc.want)
		}
	}
}

func TestServeAll(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	free := freeAddr(t)
	handler := func(addr string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, addr) })
	}

	if err := serveAll(context.Background(), []string{free, taken.Addr().String()}, handler, discard); err == nil {
		t.Fatal("serveAll started with one of its ports in use")
	}
	if ln, err := net.Listen("tcp", free); err != nil {
		t.Errorf("a failed start kept %s bound: %v", free, err)
	} else {
		ln.Close()
	}

	a, b := freeAddr(t), freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveAll(ctx, []string{a, b}, handler, discard) }()
	for _, addr := range []string{a, b} {
		eventually(t, addr+" to answer as itself", func() bool {
			res, err := http.Get("http://" + addr + "/")
			if err != nil {
				return false
			}
			defer res.Body.Close()
			body, _ := io.ReadAll(res.Body)
			return string(body) == addr
		})
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serveAll after shutdown = %v, want nil", err)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestEndpointRouterAnyHost(t *testing.T) {
	router := endpointRouter{anyHost: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })}
	for _, host := range []string{"api.example.com", "localhost:8080", ""} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = host
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusTeapot {
			t.Errorf("Host %q: %d, want the single endpoint to answer every Host", host, w.Code)
		}
	}
}

// Streams must reach the caller as the upstream writes them, not when it finishes: SSE
// from MCP servers and streamed LLM responses are most of what passes through.
func TestStreamsAreNotBuffered(t *testing.T) {
	finish := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: first\n\n")
		http.NewResponseController(w).Flush()
		<-finish
		io.WriteString(w, "data: last\n\n")
	}))
	defer upstream.Close()
	up, _ := url.Parse(upstream.URL)

	pool := newPool(time.Minute, discard, func(context.Context, []string) (http.RoundTripper, io.Closer, error) {
		return newTransport((&net.Dialer{}).DialContext), closerFunc(func() error { return nil }), nil
	})
	defer pool.Close()
	front := httptest.NewServer(&handler{
		verifier: fakeVerifier{claims: Claims{"groups": []any{"eng"}}},
		rules:    []Rule{{Name: "eng", Claims: map[string][]string{"groups": {"eng"}}, Tags: []string{"tag:eng"}}},
		pool:     pool,
		via:      Endpoint{upstreamURL: up}.proxy(discard),
		log:      discard,
	})
	defer front.Close()
	defer close(finish) // before front.Close, which waits for the stream to end

	req, _ := http.NewRequest(http.MethodGet, front.URL+"/events", nil)
	req.Header.Set("Authorization", "Bearer x.y.z")
	first := make(chan string, 1)
	go func() {
		resp, err := front.Client().Do(req)
		if err != nil {
			first <- err.Error()
			return
		}
		defer resp.Body.Close()
		line, _ := bufio.NewReader(resp.Body).ReadString('\n')
		first <- line
	}()

	select {
	case line := <-first:
		if line != "data: first\n" {
			t.Fatalf("first line = %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first event did not arrive while the upstream held the stream open")
	}
}
