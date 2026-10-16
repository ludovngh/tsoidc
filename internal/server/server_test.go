package server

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

	"github.com/ludovngh/tsoidc/internal/config"
	"github.com/ludovngh/tsoidc/internal/pool"
	"github.com/ludovngh/tsoidc/internal/rules"
	"github.com/ludovngh/tsoidc/internal/tailnet"
)

const oauthSecret = "tskey-client-abc-123"

var discard = slog.New(slog.DiscardHandler)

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

type fakeVerifier struct {
	claims rules.Claims
	err    error
}

func (f fakeVerifier) Verify(context.Context, string) (rules.Claims, error) { return f.claims, f.err }

// recordingPool records which tags it was asked to egress as.
type recordingPool struct {
	tags [][]string
	err  error
}

// teapot answers every request, standing in for the upstream behind a node.
var teapot = roundTripperFunc(func(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusTeapot, Header: http.Header{}, Body: http.NoBody}, nil
})

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (p *recordingPool) Serve(_ context.Context, tags []string, use func(http.RoundTripper)) error {
	p.tags = append(p.tags, tags)
	if p.err != nil {
		return p.err
	}
	use(teapot)
	return nil
}

var engRules = []rules.Rule{{Name: "eng", Claims: map[string][]string{"groups": {"eng"}}, Tags: []string{"tag:eng"}}}

// newLocalPool is a real pool whose nodes dial directly instead of joining a tailnet.
func newLocalPool(t *testing.T, joins *atomic.Int32) *pool.Pool {
	p := pool.New(time.Minute, func(context.Context, []string) (http.RoundTripper, io.Closer, error) {
		if joins != nil {
			joins.Add(1)
		}
		return &http.Transport{}, io.NopCloser(nil), nil
	}, discard)
	t.Cleanup(p.Close)
	return p
}

func TestHandler(t *testing.T) {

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
			verifier:   fakeVerifier{claims: rules.Claims{"groups": []any{"sales"}}},
			wantStatus: http.StatusForbidden,
			wantLog:    "no_rule",
		},
		{
			name:       "node unavailable",
			auth:       "Bearer x.y.z",
			verifier:   fakeVerifier{claims: rules.Claims{"groups": []any{"eng"}}},
			poolErr:    errors.New("tag:eng not owned"),
			wantStatus: http.StatusBadGateway,
			wantTags:   []string{"tag:eng"},
			wantLog:    "node_unavailable",
		},
		{
			name:       "mapped and proxied",
			auth:       "bearer x.y.z", // scheme is case-insensitive
			verifier:   fakeVerifier{claims: rules.Claims{"groups": []any{"eng"}}},
			wantStatus: http.StatusTeapot,
			wantTags:   []string{"tag:eng"},
			wantLog:    "proxied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingPool{err: tc.poolErr}
			var logged bytes.Buffer
			h := &handler{verifier: tc.verifier, rules: engRules, pool: rec, via: tailnet.Proxy(&url.URL{Scheme: "http", Host: "upstream.test"}, false, discard), log: slog.New(slog.NewJSONHandler(&logged, nil))}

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
			case tc.wantTags == nil && len(rec.tags) > 0:
				t.Errorf("pool used with %v, want no egress at all", rec.tags)
			case tc.wantTags != nil && !reflect.DeepEqual(rec.tags, [][]string{tc.wantTags}):
				t.Errorf("pool used with %v, want %v once", rec.tags, tc.wantTags)
			}
		})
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
	nodes := newLocalPool(t, &joins)

	eng := fakeVerifier{claims: rules.Claims{"groups": []any{"eng"}}}
	endpoint := func(host string, v tokenVerifier, up *url.URL) http.Handler {
		return &handler{host: host, verifier: v, rules: engRules, pool: nodes, via: tailnet.Proxy(up, false, discard), log: discard}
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
	cfg := config.Default()
	cfg.Listen = ":8080"
	cfg.AuthKey = oauthSecret
	for _, ep := range []struct{ host, listen string }{{"api.example.com", ""}, {"mcp.example.com", ":8081"}} {
		cfg.Endpoints = append(cfg.Endpoints, config.Endpoint{
			Host: ep.host, Listen: ep.listen, Upstream: "http://up.ts.net",
			Issuers: []config.Issuer{{Issuer: "https://idp.example.com", Audiences: []string{ep.host}}},
			Rules:   []rules.Rule{{Name: "eng", Claims: map[string][]string{"groups": {"eng"}}, Tags: []string{"tag:eng"}}},
		})
	}
	if err := cfg.Validate(); err != nil {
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

	front := httptest.NewServer(&handler{
		verifier: fakeVerifier{claims: rules.Claims{"groups": []any{"eng"}}},
		rules:    engRules,
		pool:     newLocalPool(t, nil),
		via:      tailnet.Proxy(up, false, discard),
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
