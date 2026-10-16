package tailnet

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"tailscale.com/tsnet"

	"github.com/ludovngh/tsoidc/internal/config"
	"github.com/ludovngh/tsoidc/internal/rules"
)

var discard = slog.New(slog.DiscardHandler)

// The project's contract, against a real tailnet: a request proxied through a node joined
// with tags arrives upstream from a peer that the tailnet itself says wears those tags.
//
// Needs TS_TEST_AUTHKEY, an OAuth client secret allowed to apply TS_TEST_TAG, and a
// policy that owns TS_TEST_TAG and lets it reach itself on port 80.
func TestTailnetIdentity(t *testing.T) {
	key, tag := os.Getenv("TS_TEST_AUTHKEY"), os.Getenv("TS_TEST_TAG")
	if key == "" || tag == "" {
		t.Skip("set TS_TEST_AUTHKEY and TS_TEST_TAG to run against a real tailnet")
	}
	key = withPreauthorized(key)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	echo := &tsnet.Server{
		Hostname:      "tsoidc-test-echo",
		Dir:           t.TempDir(),
		AuthKey:       key,
		AdvertiseTags: []string{tag},
		Ephemeral:     true,
		Logf:          func(string, ...any) {},
	}
	defer echo.Close()
	st, err := echo.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := echo.Listen("tcp", ":80")
	if err != nil {
		t.Fatal(err)
	}
	lc, err := echo.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := lc.WhoIs(r.Context(), r.RemoteAddr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		io.WriteString(w, rules.TagKey(who.Node.Tags))
	}))

	cfg := config.Default()
	cfg.StateDir, cfg.HostnamePrefix, cfg.AuthKey = t.TempDir(), "tsoidc-test", key
	transport, node, err := Join(cfg, discard)(ctx, []string{tag})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	upstream := &url.URL{Scheme: "http", Host: st.TailscaleIPs[0].String()}
	w := httptest.NewRecorder()
	newReverseProxy(upstream, false, transport, discard).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK || w.Body.String() != tag {
		t.Fatalf("upstream saw %d %q, want a peer tagged %s", w.Code, w.Body.String(), tag)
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

		// Listed here, not shared with the code, so dropping one from the code fails this.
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
func TestNodeHostname(t *testing.T) {
	got := nodeHostname("tsoidc", []string{"tag:tsoidc-eng", "tag:admin"})
	if !strings.HasPrefix(got, "tsoidc-admin-tsoidc-eng-") {
		t.Errorf("got %q, want the tags readable in it", got)
	}
	if again := nodeHostname("tsoidc", []string{"tag:admin", "tag:tsoidc-eng"}); again != got {
		t.Errorf("tag order changed the name: %q vs %q", again, got)
	}
}

// The name picks the state dir, so two tag sets must never share one.
func TestNodeHostnameIsUniquePerTagSet(t *testing.T) {
	long := strings.Repeat("x", 60)
	for _, pair := range [][2][]string{
		{{"tag:a-b"}, {"tag:a", "tag:b"}},
		{{"tag:Eng"}, {"tag:eng"}},
		{{"tag:" + long + "1"}, {"tag:" + long + "2"}},
	} {
		a, b := nodeHostname("tsoidc", pair[0]), nodeHostname("tsoidc", pair[1])
		if a == b {
			t.Errorf("%v and %v both named %q", pair[0], pair[1], a)
		}
		for _, name := range []string{a, b} {
			if len(name) > 63 || !regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`).MatchString(name) {
				t.Errorf("%q is not a valid hostname", name)
			}
		}
	}
}

func TestWithPreauthorized(t *testing.T) {
	for in, want := range map[string]string{
		"tskey-auth-xyz":                     "tskey-auth-xyz",
		"tskey-client-x":                     "tskey-client-x?preauthorized=true",
		"tskey-client-x?ephemeral=true":      "tskey-client-x?ephemeral=true&preauthorized=true",
		"tskey-client-x?preauthorized=false": "tskey-client-x?preauthorized=false",
		"":                                   "",
	} {
		if got := withPreauthorized(in); got != want {
			t.Errorf("withPreauthorized(%q) = %q, want %q", in, got, want)
		}
	}
}
