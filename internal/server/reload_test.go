package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"syscall"
	"testing"

	"github.com/ludovngh/tsoidc/internal/config"
	"github.com/ludovngh/tsoidc/internal/rules"
)

// configFor is a valid single-endpoint config whose one rule admits group.
func configFor(t *testing.T, group string) config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Upstream = "http://api.ts.net"
	cfg.Issuers = []config.Issuer{{Issuer: "https://idp.example.com", Audiences: []string{"tsoidc"}}}
	cfg.Rules = []rules.Rule{{Name: group, Claims: map[string][]string{"groups": {group}}, Tags: []string{"tag:" + group}}}
	cfg.AuthKey = oauthSecret
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newTestServer(t *testing.T, cfg config.Config, verifierErr *error) (*server, *recordingPool) {
	t.Helper()
	rec := &recordingPool{}
	s := &server{pool: rec, log: discard, newVerifier: func(context.Context, []config.Issuer) (tokenVerifier, error) {
		if *verifierErr != nil {
			return nil, *verifierErr
		}
		return fakeVerifier{claims: rules.Claims{"groups": []any{"eng"}}}, nil
	}}
	if err := s.apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	return s, rec
}

func status(s *server) int {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer x.y.z")
	w := httptest.NewRecorder()
	s.on(s.current.Load().cfg.Listen).ServeHTTP(w, r)
	return w.Code
}

func TestReload(t *testing.T) {
	var discoveryErr error
	withRestart := configFor(t, "ops")
	withRestart.Listen = ":9999"
	moved := configFor(t, "ops")
	moved.Endpoints = []config.Endpoint{moved.Endpoint}
	moved.Endpoint = config.Endpoint{Listen: moved.Listen}
	moved.Endpoints[0].Host, moved.Endpoints[0].Listen = "api.example.com", ":8081"

	for _, tc := range []struct {
		name        string
		next        config.Config
		discovery   error
		wantErr     bool
		wantStatus  int // for a caller in group eng, after the reload
		wantVersion bool
	}{
		{"rule removed: its callers are denied", configFor(t, "ops"), nil, false, http.StatusForbidden, true},
		{"same config", configFor(t, "eng"), nil, false, http.StatusTeapot, false},
		{"listener change needs a restart", withRestart, nil, true, http.StatusTeapot, false},
		{"new listener needs a restart", moved, nil, true, http.StatusTeapot, false},
		{"discovery fails", configFor(t, "ops"), errors.New("issuer unreachable"), true, http.StatusTeapot, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			discoveryErr = nil
			s, _ := newTestServer(t, configFor(t, "eng"), &discoveryErr)
			if got := status(s); got != http.StatusTeapot {
				t.Fatalf("before reload: %d, want the eng caller proxied", got)
			}
			before := s.version()

			discoveryErr = tc.discovery
			err := s.apply(context.Background(), tc.next)
			if (err != nil) != tc.wantErr {
				t.Fatalf("apply() = %v, want error %v", err, tc.wantErr)
			}
			if got := status(s); got != tc.wantStatus {
				t.Errorf("after reload: %d, want %d", got, tc.wantStatus)
			}
			if changed := s.version() != before; changed != tc.wantVersion {
				t.Errorf("version %s → %s, want changed=%v", before, s.version(), tc.wantVersion)
			}
		})
	}
}

func TestReloadOnSignal(t *testing.T) {
	var discoveryErr error
	s, _ := newTestServer(t, configFor(t, "eng"), &discoveryErr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type loaded struct {
		cfg config.Config
		err error
	}
	hup := make(chan os.Signal)
	loads := make(chan loaded, 1)
	go s.reloadOn(ctx, hup, func() (config.Config, error) { l := <-loads; return l.cfg, l.err })

	before := s.version()
	broken := loaded{err: errors.New("config file does not parse")}
	loads <- broken
	hup <- syscall.SIGHUP
	loads <- broken
	hup <- syscall.SIGHUP // accepted only once the first reload has finished
	if s.version() != before || status(s) != http.StatusTeapot {
		t.Fatalf("a broken config replaced the one in force")
	}

	loads <- loaded{cfg: configFor(t, "ops")}
	hup <- syscall.SIGHUP
	eventually(t, "the reload to take", func() bool { return s.version() != before })
	if got := status(s); got != http.StatusForbidden {
		t.Errorf("after reload: %d, want the eng caller denied", got)
	}
}
