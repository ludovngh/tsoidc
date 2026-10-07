package main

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
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"tailscale.com/tsnet"
)

// joinTailnet returns the joinFunc that brings nodes up with tsnet. A failure here is
// almost always the tailnet policy: the tag has no tagOwners entry, or the OAuth client
// is not allowed to apply it. The error carries Tailscale's own message.
func joinTailnet(cfg Config, log *slog.Logger) joinFunc {
	return func(ctx context.Context, tags []string) (http.RoundTripper, io.Closer, error) {
		hostname := nodeHostname(cfg.HostnamePrefix, tags)
		srv := &tsnet.Server{
			Hostname: hostname,
			Dir:      filepath.Join(cfg.StateDir, hostname),
			// Given an OAuth client secret, tsnet mints a single-use, ephemeral key carrying
			// AdvertiseTags itself, so nothing long-lived is minted and nothing has to be
			// revoked when a node goes away. Given a tagged auth key, AdvertiseTags must be
			// tags that key may apply, and a mismatch fails here rather than silently.
			AuthKey:       cfg.AuthKey,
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

// proxy sends this endpoint's requests out through a node's transport.
func (ep Endpoint) proxy(log *slog.Logger) func(http.RoundTripper) http.Handler {
	return func(transport http.RoundTripper) http.Handler {
		return newReverseProxy(ep.upstreamURL, ep.PassAuthorization, transport, log)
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
			// Drop caller-supplied forwarding headers rather than passing them on: the
			// upstream's notion of who is calling comes from the tailnet, and a header it
			// might trust instead should not be attacker-settable through this hop.
			// ReverseProxy already strips these when Rewrite is set; deleting them here keeps
			// the guarantee if this ever moves to Director, which does not.
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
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

var notHostname = regexp.MustCompile(`[^a-z0-9-]+`)

// nodeHostname is readable in the admin console, and unique per tag set: the readable
// part is lossy, and the name also picks the node's state dir.
func nodeHostname(prefix string, tags []string) string {
	key := tagKey(tags)
	sum := sha256.Sum256([]byte(key))
	suffix := "-" + hex.EncodeToString(sum[:4])

	readable := strings.ToLower(strings.ReplaceAll(key, "tag:", ""))
	readable = strings.Trim(notHostname.ReplaceAllString(prefix+"-"+readable, "-"), "-")
	readable = strings.TrimRight(readable[:min(len(readable), 63-len(suffix))], "-")
	return readable + suffix
}

func firstIP[T fmt.Stringer](ips []T) string {
	if len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}
