// Package tailnet joins the tailnet as a tagged tsnet node and proxies through it.
package tailnet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"tailscale.com/tsnet"

	"github.com/ludovngh/tsoidc/internal/config"
	"github.com/ludovngh/tsoidc/internal/rules"
)

// Join returns the pool.JoinFunc that brings nodes up with tsnet. A failure here is
// almost always the tailnet policy: the tag has no tagOwners entry, or the OAuth client
// is not allowed to apply it. The error carries Tailscale's own message.
func Join(cfg config.Config, log *slog.Logger) func(ctx context.Context, tags []string) (http.RoundTripper, io.Closer, error) {
	prefix, stateDir, authKey := cfg.HostnamePrefix, cfg.StateDir, withPreauthorized(cfg.AuthKey)
	return func(ctx context.Context, tags []string) (http.RoundTripper, io.Closer, error) {
		hostname := nodeHostname(prefix, tags)
		srv := &tsnet.Server{
			Hostname: hostname,
			Dir:      filepath.Join(stateDir, hostname),
			// A tagged auth key fails here unless AdvertiseTags are tags it may apply; an
			// OAuth secret mints a single-use key carrying them (see config.Config.AuthKey).
			AuthKey:       authKey,
			AdvertiseTags: tags,
			Ephemeral:     true, // the node deregisters itself when this process lets go of it
			UserLogf: func(f string, a ...any) {
				log.Info("tsnet: "+strings.TrimSpace(fmt.Sprintf(f, a...)), "node", hostname)
			},
			Logf: func(string, ...any) {},
		}

		st, err := srv.Up(ctx)
		if err != nil {
			srv.Close()
			return nil, nil, fmt.Errorf("join tailnet as %v: %w", tags, err)
		}
		log.Info("node up", "node", hostname, "tags", strings.Join(tags, ","), "ip", firstIP(st.TailscaleIPs))
		return newTransport(srv.Dial), srv, nil
	}
}

// newTransport is a node's one transport. It must stay per node: its dialer IS the
// identity, so a shared transport would pool connections across identities and hand one
// caller another's node.
func newTransport(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Transport {
	return &http.Transport{
		DialContext:         dial,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
}

// Proxy sends requests to upstream through whichever node's transport it is given.
func Proxy(upstream *url.URL, passAuthorization bool, log *slog.Logger) func(http.RoundTripper) http.Handler {
	return func(transport http.RoundTripper) http.Handler {
		return newReverseProxy(upstream, passAuthorization, transport, log)
	}
}

func newReverseProxy(upstream *url.URL, passAuthorization bool, transport http.RoundTripper, log *slog.Logger) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Host = upstream.Host
			if !passAuthorization {
				r.Out.Header.Del("Authorization")
			}
			// The upstream identifies callers by tailnet peer, so no caller-set header may claim
			// otherwise. Rewrite strips these already; Director would not, so delete them anyway.
			for _, h := range forwardingHeaders {
				r.Out.Header.Del(h)
			}
		},
		Transport: transport,
		// Stream responses through as they arrive. SSE and other long-lived streams look
		// like a hang with the default buffering, and they are most of what this carries.
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Error("upstream", "err", err, "path", r.URL.Path)
			http.Error(w, "upstream error", http.StatusBadGateway)
		},
	}
}

var forwardingHeaders = []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"}

var notHostname = regexp.MustCompile(`[^a-z0-9-]+`)

// nodeHostname is readable in the admin console, and unique per tag set: the readable
// part is lossy, and the name also picks the node's state dir.
func nodeHostname(prefix string, tags []string) string {
	key := rules.TagKey(tags)
	sum := sha256.Sum256([]byte(key))
	suffix := "-" + hex.EncodeToString(sum[:4])

	readable := strings.ToLower(strings.ReplaceAll(key, "tag:", ""))
	readable = strings.Trim(notHostname.ReplaceAllString(prefix+"-"+readable, "-"), "-")
	readable = strings.TrimRight(readable[:min(len(readable), 63-len(suffix))], "-")
	return readable + suffix
}

func firstIP(ips []netip.Addr) string {
	if len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

// withPreauthorized makes the keys tsnet mints from an OAuth secret pre-authorized.
// tsnet defaults them to ephemeral (what we want) but not pre-authorized, and a node
// waiting on manual approval in a tailnet with device approval on looks like a hang.
// An explicit `preauthorized=` on the secret is left alone.
func withPreauthorized(key string) string {
	if !strings.HasPrefix(key, "tskey-client-") || strings.Contains(key, "preauthorized=") {
		return key
	}
	if strings.Contains(key, "?") {
		return key + "&preauthorized=true"
	}
	return key + "?preauthorized=true"
}
