// Package server is the HTTP side of tsoidc: listeners, routing by Host, config reload,
// and the request path that verifies, maps and proxies.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ludovngh/tsoidc/internal/auth"
	"github.com/ludovngh/tsoidc/internal/config"
	"github.com/ludovngh/tsoidc/internal/pool"
	"github.com/ludovngh/tsoidc/internal/tailnet"
)

// healthPath is under a prefix no sane upstream uses, so the health check never shadows
// one of the upstream's own paths.
const healthPath = "/.tsoidc/healthz"

// Run serves cfg until ctx is cancelled, reloading the config on SIGHUP. version is
// the build's, reported by the health check.
func Run(ctx context.Context, cfg config.Config, reload func() (config.Config, error), version string, log *slog.Logger) error {
	nodes := pool.New(cfg.IdleTimeout, tailnet.Join(cfg, log), log)
	defer nodes.Close()

	s := &server{pool: nodes, log: log, newVerifier: newOIDCVerifier}
	if err := s.apply(ctx, cfg); err != nil {
		return err
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go s.reloadOn(ctx, hup, reload)

	health := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "version": version, "nodes": nodes.Nodes(), "config": s.version()})
	}
	log.Info("starting", "version", version)
	return serveAll(ctx, cfg.ListenAddrs(), func(addr string) http.Handler {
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
		log.Info("listening", "addr", addrs[i])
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
	newVerifier verifierFactory
	current     atomic.Pointer[inForce]
}

type inForce struct {
	cfg     config.Config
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
func (s *server) apply(ctx context.Context, cfg config.Config) error {
	if cur := s.current.Load(); cur != nil {
		if changed := restartOnly(cur.cfg, cfg); len(changed) > 0 {
			return fmt.Errorf("%s cannot change without a restart", strings.Join(changed, ", "))
		}
	}
	routers := map[string]endpointRouter{}
	for addr, endpoints := range cfg.Listeners() {
		router, err := newEndpointRouter(ctx, endpoints, s.pool, s.newVerifier, s.log)
		if err != nil {
			return err
		}
		routers[addr] = router
	}
	s.current.Store(&inForce{cfg: cfg, routers: routers, version: cfg.Version()})
	return nil
}

func (s *server) reloadOn(ctx context.Context, hup <-chan os.Signal, load func() (config.Config, error)) {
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
func restartOnly(old, next config.Config) []string {
	var changed []string
	for _, f := range []struct {
		name string
		same bool
	}{
		{"listen", slices.Equal(old.ListenAddrs(), next.ListenAddrs())},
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

// verifierFactory builds the verifier for an endpoint's issuers; tests substitute a fake.
type verifierFactory func(context.Context, []config.Issuer) (tokenVerifier, error)

func newOIDCVerifier(ctx context.Context, issuers []config.Issuer) (tokenVerifier, error) {
	v, err := auth.NewVerifier(ctx, issuers)
	if err != nil {
		return nil, err
	}
	return v, nil
}
