// Command tsoidc bridges OIDC-authenticated HTTP callers onto a Tailscale tailnet.
//
// A caller presents an OIDC bearer token. tsoidc verifies it, maps its claims to a
// tailnet tag set, and proxies the request to the configured upstream from a tsnet
// node wearing exactly those tags. See docs/ARCHITECTURE.md for why.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/ludovngh/tsoidc/internal/config"
	"github.com/ludovngh/tsoidc/internal/server"
)

// version is set at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

func main() {
	cfg, opts, err := parseArgs(os.Args[1:], os.Getenv, os.Stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		os.Exit(0)
	case errors.Is(err, errUsage):
		os.Exit(2)
	case err != nil:
		fmt.Fprintln(os.Stderr, "tsoidc:", err)
		os.Exit(2)
	case opts.version:
		fmt.Println(version)
		os.Exit(0)
	case opts.check:
		fmt.Printf("ok: %d endpoint(s), config %s\n", len(cfg.ServedEndpoints()), cfg.Version())
		os.Exit(0)
	}

	log := newLogger(opts.logJSON)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reload := func() (config.Config, error) {
		cfg, _, err := parseArgs(os.Args[1:], os.Getenv, io.Discard)
		return cfg, err
	}
	if err := server.Run(ctx, cfg, reload, version, log); err != nil {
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
