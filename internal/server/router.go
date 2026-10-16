package server

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/ludovngh/tsoidc/internal/config"
	"github.com/ludovngh/tsoidc/internal/tailnet"
)

// endpointRouter sends a request to the endpoint for its Host. A top-level config is one
// endpoint under anyHost and answers on every Host; with endpoints, an unknown Host is a
// 404, never a fallback.
type endpointRouter map[string]http.Handler

const anyHost = ""

func newEndpointRouter(ctx context.Context, endpoints []config.Endpoint, pool egressPool, newVerifier verifierFactory, log *slog.Logger) (endpointRouter, error) {
	router := endpointRouter{}
	for _, ep := range endpoints {
		upstream, err := url.Parse(ep.Upstream)
		if err != nil {
			return nil, err
		}
		verifier, err := newVerifier(ctx, ep.Issuers)
		if err != nil {
			return nil, fmt.Errorf("oidc discovery: %w", err)
		}
		router[ep.Host] = &handler{
			host:     ep.Host,
			verifier: verifier,
			rules:    ep.Rules,
			pool:     pool,
			via:      tailnet.Proxy(upstream, ep.PassAuthorization, log),
			log:      log,
		}
		log.Info("endpoint", "host", cmp.Or(ep.Host, "*"), "upstream", ep.Upstream, "rules", len(ep.Rules))
	}
	return router, nil
}

func (er endpointRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h, ok := er[anyHost]
	if !ok {
		h, ok = er[requestHost(r)]
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	h.ServeHTTP(w, r)
}

// requestHost is the request's Host, lowercased and without a port.
func requestHost(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}
