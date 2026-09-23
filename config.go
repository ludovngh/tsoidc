package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the whole of tsoidc's configuration. `${VAR}` is expanded from the
// environment before parsing, so secrets stay out of the file.
type Config struct {
	Listen   string `yaml:"listen"`
	Upstream string `yaml:"upstream"` // any address reachable ON the tailnet

	// PassAuthorization forwards the caller's bearer token upstream as well. Off by
	// default: the upstream identifies the caller by tailnet peer identity, so the token
	// is not needed there, and forwarding a credential further than it must go is how
	// blast radius grows.
	PassAuthorization bool `yaml:"passAuthorization"`

	Issuers   []IssuerConfig  `yaml:"issuers"`
	Tailscale TailscaleConfig `yaml:"tailscale"`
	Rules     []Rule          `yaml:"rules"`

	upstreamURL *url.URL
}

// IssuerConfig is one accepted OIDC issuer. Audiences is REQUIRED: a token with no
// audience binding is replayable against any service that trusts the issuer, so an
// issuer with no audiences configured is a configuration error, not a wide-open default.
type IssuerConfig struct {
	Issuer    string   `yaml:"issuer"`
	Audiences []string `yaml:"audiences"`
}

// TailscaleConfig says how nodes join. Two ways:
//
//   - oauthClientId/oauthClientSecret (recommended): tsoidc mints a single-use,
//     ephemeral, pre-authorized auth key per tag set. This is the only way to serve
//     more than one identity, because a static key's tags are fixed when it is created.
//   - authKey: a static, already-tagged key. Simple, but every node it registers wears
//     that key's tags — usable only with a single rule.
type TailscaleConfig struct {
	Tailnet           string `yaml:"tailnet"` // "-" = the OAuth client's own tailnet
	OAuthClientID     string `yaml:"oauthClientId"`
	OAuthClientSecret string `yaml:"oauthClientSecret"`
	AuthKey           string `yaml:"authKey"`

	HostnamePrefix string        `yaml:"hostnamePrefix"` // node names: <prefix>-<tags>
	StateDir       string        `yaml:"stateDir"`       // tsnet state; disposable for ephemeral nodes
	IdleTimeout    time.Duration `yaml:"idleTimeout"`    // close a node unused for this long
}

// LoadConfig reads, expands, defaults and validates the config file.
func LoadConfig(path string) (Config, error) {
	var cfg Config

	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := yaml.Unmarshal([]byte(os.ExpandEnv(string(raw))), &cfg); err != nil {
		return cfg, err
	}

	if cfg.Listen == "" {
		cfg.Listen = ":8080"
	}
	if cfg.Tailscale.Tailnet == "" {
		cfg.Tailscale.Tailnet = "-"
	}
	if cfg.Tailscale.HostnamePrefix == "" {
		cfg.Tailscale.HostnamePrefix = "tsoidc"
	}
	if cfg.Tailscale.StateDir == "" {
		cfg.Tailscale.StateDir = "/var/lib/tsoidc"
	}
	if cfg.Tailscale.IdleTimeout == 0 {
		cfg.Tailscale.IdleTimeout = 15 * time.Minute
	}

	return cfg, cfg.validate()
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

	ts := c.Tailscale
	hasOAuth := ts.OAuthClientID != "" && ts.OAuthClientSecret != ""
	if !hasOAuth && ts.AuthKey == "" {
		return fmt.Errorf("tailscale: set either oauthClientId+oauthClientSecret or authKey")
	}
	if !hasOAuth && len(distinctTagSets(c.Rules)) > 1 {
		return fmt.Errorf("tailscale: a static authKey carries fixed tags, so it cannot serve %d distinct tag sets — use an OAuth client", len(distinctTagSets(c.Rules)))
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
