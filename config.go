package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the whole of tsoidc's configuration. Every field can be set by a flag; a
// file is only needed for more than one issuer or rule.
type Config struct {
	Listen   string `yaml:"listen"`
	Upstream string `yaml:"upstream"` // any address reachable ON the tailnet

	// PassAuthorization forwards the caller's bearer token upstream as well. Off by
	// default: the upstream identifies the caller by tailnet peer identity, so the token
	// is not needed there, and forwarding a credential further than it must go is how
	// blast radius grows.
	PassAuthorization bool `yaml:"passAuthorization"`

	Issuers []IssuerConfig `yaml:"issuers"`
	Rules   []Rule         `yaml:"rules"`

	StateDir       string        `yaml:"stateDir"`       // tsnet state; disposable, the nodes are ephemeral
	HostnamePrefix string        `yaml:"hostnamePrefix"` // node names: <prefix>-<tags>-<hash>
	IdleTimeout    time.Duration `yaml:"idleTimeout"`    // close a node unused for this long

	// AuthKey is how nodes join, read from the environment only — never from the file or
	// a flag, so it ends up in neither a repo nor `ps`. Either:
	//
	//   - an OAuth client secret (tskey-client-…): tsnet mints a single-use, ephemeral key
	//     per node with that node's tags. The only way to serve more than one tag set.
	//   - a tagged auth key: every node wears that key's tags, so it serves one tag set.
	AuthKey string `yaml:"-"`

	upstreamURL *url.URL
}

// IssuerConfig is one accepted OIDC issuer. Audiences is REQUIRED: a token with no
// audience binding is replayable against any service that trusts the issuer, so an
// issuer with no audiences configured is a configuration error, not a wide-open default.
type IssuerConfig struct {
	Issuer    string   `yaml:"issuer"`
	Audiences []string `yaml:"audiences"`
}

func defaultConfig() Config {
	return Config{
		Listen:         "localhost:8080",
		StateDir:       defaultStateDir(),
		HostnamePrefix: "tsoidc",
		IdleTimeout:    15 * time.Minute,
	}
}

func defaultStateDir() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "tsoidc")
}

// loadFile decodes a config file over cfg, so keys the file leaves out keep their
// current values. Unknown keys are an error: a typo in a security config should not be
// silently ignored.
func loadFile(path string, cfg *Config) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// authKeyFromEnv returns the Tailscale credential, under the names tsnet itself reads.
func authKeyFromEnv(getenv func(string) string) string {
	return cmp.Or(getenv("TS_AUTHKEY"), getenv("TS_AUTH_KEY"), getenv("TS_CLIENT_SECRET"))
}

func isOAuthSecret(key string) bool {
	return strings.HasPrefix(key, "tskey-client-")
}

// withPreauthorized makes the keys tsnet mints from an OAuth secret pre-authorized.
// tsnet defaults them to ephemeral (what we want) but not pre-authorized, and a node
// waiting on manual approval in a tailnet with device approval on looks like a hang.
// An explicit `preauthorized=` on the secret is left alone.
func withPreauthorized(key string) string {
	if !isOAuthSecret(key) || strings.Contains(key, "preauthorized=") {
		return key
	}
	if strings.Contains(key, "?") {
		return key + "&preauthorized=true"
	}
	return key + "?preauthorized=true"
}

func (c *Config) validate() error {
	if c.Upstream == "" {
		return fmt.Errorf("upstream is required")
	}
	u, err := url.Parse(c.Upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("upstream %q is not an absolute URL", c.Upstream)
	}
	c.upstreamURL = u

	if len(c.Issuers) == 0 {
		return fmt.Errorf("at least one issuer is required")
	}
	for i, is := range c.Issuers {
		if is.Issuer == "" {
			return fmt.Errorf("issuers[%d]: issuer is required", i)
		}
		if !strings.HasPrefix(is.Issuer, "https://") {
			return fmt.Errorf("issuers[%d]: issuer must be https", i)
		}
		if len(is.Audiences) == 0 {
			return fmt.Errorf("issuers[%d] (%s): at least one audience is required — an unbound token is replayable", i, is.Issuer)
		}
	}

	if len(c.Rules) == 0 {
		return fmt.Errorf("at least one rule is required (no rules = nothing is reachable)")
	}
	for i, r := range c.Rules {
		if err := r.validate(); err != nil {
			return fmt.Errorf("rules[%d] (%s): %w", i, r.Name, err)
		}
	}

	if c.AuthKey == "" {
		return fmt.Errorf("no Tailscale credential: set TS_AUTHKEY to an OAuth client secret (tskey-client-…) or a tagged auth key")
	}
	if n := len(distinctTagSets(c.Rules)); n > 1 && !isOAuthSecret(c.AuthKey) {
		return fmt.Errorf("a plain auth key carries fixed tags, so it cannot serve %d distinct tag sets — use an OAuth client secret", n)
	}
	return nil
}

func distinctTagSets(rules []Rule) map[string]bool {
	out := map[string]bool{}
	for _, r := range rules {
		out[tagKey(r.Tags)] = true
	}
	return out
}
