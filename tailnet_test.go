package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"tailscale.com/tsnet"
)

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
		io.WriteString(w, tagKey(who.Node.Tags))
	}))

	cfg := defaultConfig()
	cfg.StateDir, cfg.HostnamePrefix, cfg.AuthKey = t.TempDir(), "tsoidc-test", key
	transport, node, err := joinTailnet(cfg, discard)(ctx, []string{tag})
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
