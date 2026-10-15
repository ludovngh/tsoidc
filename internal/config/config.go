// Package config turns a YAML file and the environment into a validated Config, and
// fails closed on anything it does not understand.
package config

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ludovngh/tsoidc/internal/rules"
)

// Config is the whole of tsoidc's configuration. Every field of a single endpoint can be
// set by a flag; a file is only needed for more than one issuer, rule or endpoint.
type Config struct {
	// Endpoint is the one upstream a top-level config describes. It answers on any Host.
	// Its listen is the process's listener, which every endpoint without its own uses.
	Endpoint `yaml:",inline"`

	// Endpoints serves several upstreams from one process, each on its own Host and with
	// its own issuers and rules. Set this or the top-level endpoint, never both.
	Endpoints []Endpoint `yaml:"endpoints"`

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
}

// Endpoint is one upstream and who may reach it. Issuers belong to the endpoint, not the
// process, so that a token's audience binds it to one endpoint and cannot be replayed at
// another.
type Endpoint struct {
	Host     string `yaml:"host"`     // the request Host this endpoint answers; only under endpoints
	Upstream string `yaml:"upstream"` // any address reachable ON the tailnet

	// Listen, under endpoints, serves this endpoint on its own address and on no other,
	// so a firewall can admit a different set of callers to it than to the rest.
	Listen string `yaml:"listen"`

	// PassAuthorization forwards the caller's bearer token upstream as well. Off by
	// default: the upstream identifies the caller by tailnet peer identity, so the token
	// is not needed there, and forwarding a credential further than it must go is how
	// blast radius grows.
	PassAuthorization bool `yaml:"passAuthorization"`

	Issuers []Issuer     `yaml:"issuers"`
	Rules   []rules.Rule `yaml:"rules"`
}

// Issuer is one accepted OIDC issuer. Audiences is REQUIRED: a token with no
// audience binding is replayable against any service that trusts the issuer, so an
// issuer with no audiences configured is a configuration error, not a wide-open default.
type Issuer struct {
	Issuer    string   `yaml:"issuer"`
	Audiences []string `yaml:"audiences"`
}

// sharedIssuers sign tokens for every customer of their platform, mapped to the claims
// that name the customer. A rule that can match one of these issuers must pin one of
// those claims, or it admits the platform's other users.
var sharedIssuers = map[string][]string{
	"https://token.actions.githubusercontent.com": githubPins,
	"https://gitlab.com":                          {"namespace_id", "namespace_path", "project_id", "project_path"},
	"https://accounts.google.com":                 {"sub", "email", "hd"},
	"https://agent.buildkite.com":                 {"organization_slug"},
	"https://app.terraform.io":                    {"terraform_organization_id", "terraform_organization_name"},

	// Agent and sandbox platforms. Each signs for every organization on its platform,
	// so a rule that does not pin the organization admits all of them.
	//
	// Anthropic does not verify that the admin registering a gateway address owns it, so
	// another organization can point its agents at your host and get a valid aud.
	"https://identity.anthropic.com/agents": {"tenant", "sub"},
	"https://api.cursor.com":                {"team_id"},
	"https://app.devin.ai":                  {"org_id"},
	"https://oidc.deno.com":                 {"org_id"},
	"https://oidc.modal.com":                {"workspace_id"},
	"https://id.e2b.dev":                    {"project_id"},
	"https://oidc.vercel.com":               {"owner_id"}, // global issuer mode
}

var githubPins = []string{"repository_owner_id", "repository_owner", "repository_id", "repository"}

// slugIssuers put a customer's slug in the issuer path. A rename releases the slug, and
// whoever registers it next gets that exact issuer and default aud, so these need an id
// pinned like a shared issuer.
var slugIssuers = map[string][]string{
	"https://oidc.vercel.com/": {"owner_id"}, // team issuer mode
	"https://oidc.fly.io/":     {"org_id"},

	"https://token.actions.githubusercontent.com/": githubPins, // GitHub Enterprise Cloud
}

func customerPins(iss string) ([]string, bool) {
	if pins, ok := sharedIssuers[iss]; ok {
		return pins, true
	}
	for prefix, pins := range slugIssuers {
		if strings.HasPrefix(iss, prefix) {
			return pins, true
		}
	}
	return nil, false
}

// Default is the config before any file or flag is applied.
func Default() Config {
	return Config{
		Endpoint:       Endpoint{Listen: "localhost:8080"},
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

// LoadFile decodes a config file over cfg, so keys the file leaves out keep their
// current values. Unknown keys are an error: a typo in a security config should not be
// silently ignored.
func LoadFile(path string, cfg *Config) error {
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

// AuthKeyFromEnv returns the Tailscale credential, under the names tsnet itself reads.
func AuthKeyFromEnv(getenv func(string) string) string {
	return cmp.Or(getenv("TS_AUTHKEY"), getenv("TS_AUTH_KEY"), getenv("TS_CLIENT_SECRET"))
}

func isOAuthSecret(key string) bool {
	return strings.HasPrefix(key, "tskey-client-")
}

// Validate checks the whole config, the Tailscale credential included.
func (c *Config) Validate() error {
	if err := c.ValidateEndpoints(); err != nil {
		return err
	}
	if c.AuthKey == "" {
		return fmt.Errorf("no Tailscale credential: set TS_AUTHKEY to an OAuth client secret (tskey-client-…) or a tagged auth key")
	}
	if n := len(distinctTagSets(c.ServedEndpoints())); n > 1 && !isOAuthSecret(c.AuthKey) {
		return fmt.Errorf("a plain auth key carries fixed tags, so it cannot serve %d distinct tag sets — use an OAuth client secret", n)
	}
	return nil
}

// ValidateEndpoints checks everything but the credential, so a config can be linted
// where the secret is not available.
func (c *Config) ValidateEndpoints() error {
	if c.Host != "" {
		return errors.New("host only applies to an entry under endpoints")
	}
	if len(c.Endpoints) == 0 {
		return c.Endpoint.validate()
	}
	if c.Upstream != "" || len(c.Issuers) > 0 || len(c.Rules) > 0 || c.PassAuthorization {
		return errors.New("with endpoints, upstream, issuers, rules and passAuthorization go inside each endpoint")
	}
	seen := map[string]bool{}
	for i := range c.Endpoints {
		ep := &c.Endpoints[i]
		ep.Host = strings.ToLower(ep.Host)
		if !validHost.MatchString(ep.Host) {
			return fmt.Errorf("endpoints[%d]: host %q is not a hostname (no scheme, port or path)", i, ep.Host)
		}
		if seen[ep.Host] {
			return fmt.Errorf("endpoints[%d]: host %q is used twice", i, ep.Host)
		}
		seen[ep.Host] = true
		if ep.Listen != "" {
			if _, _, err := net.SplitHostPort(ep.Listen); err != nil {
				return fmt.Errorf("endpoints[%d] (%s): listen %q is not host:port", i, ep.Host, ep.Listen)
			}
		}
		if err := ep.validate(); err != nil {
			return fmt.Errorf("endpoints[%d] (%s): %w", i, ep.Host, err)
		}
	}
	return nil
}

var validHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// Listeners groups the endpoints by the address that serves them. The process's own
// listener is always there, if only for the health check.
func (c *Config) Listeners() map[string][]Endpoint {
	out := map[string][]Endpoint{c.Listen: nil}
	for _, ep := range c.ServedEndpoints() {
		addr := cmp.Or(ep.Listen, c.Listen)
		out[addr] = append(out[addr], ep)
	}
	return out
}

// ServedEndpoints is every endpoint this process serves.
func (c *Config) ServedEndpoints() []Endpoint {
	if len(c.Endpoints) > 0 {
		return c.Endpoints
	}
	return []Endpoint{c.Endpoint}
}

// ListenAddrs is every address served, sorted.
func (c *Config) ListenAddrs() []string { return slices.Sorted(maps.Keys(c.Listeners())) }

// Version is a short hash of the endpoints, the part of the config a reload changes.
func (c *Config) Version() string {
	b, _ := json.Marshal(c.ServedEndpoints())
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

func (ep Endpoint) validate() error {
	if ep.Upstream == "" {
		return fmt.Errorf("upstream is required")
	}
	u, err := url.Parse(ep.Upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("upstream %q is not an absolute URL", ep.Upstream)
	}

	if len(ep.Issuers) == 0 {
		return fmt.Errorf("at least one issuer is required")
	}
	for i, is := range ep.Issuers {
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

	if len(ep.Rules) == 0 {
		return fmt.Errorf("at least one rule is required (no rules = nothing is reachable)")
	}
	for i, r := range ep.Rules {
		if err := cmp.Or(r.Validate(), pinsSharedIssuers(r, ep.Issuers)); err != nil {
			return fmt.Errorf("rules[%d] (%s): %w", i, r.Name, err)
		}
	}
	return nil
}

// pinsSharedIssuers fails a rule that could match a shared issuer's tokens without
// pinning one of the claims that name that issuer's customer to exact values.
func pinsSharedIssuers(r rules.Rule, issuers []Issuer) error {
	for _, is := range issuers {
		iss := strings.TrimSuffix(is.Issuer, "/")
		pins, shared := customerPins(iss)
		if !shared || !r.CanMatchIssuer(iss) || slices.ContainsFunc(pins, r.PinsExactly) {
			continue
		}
		return fmt.Errorf("matches tokens from %s, which signs for all of its users or names them by a reusable slug: "+
			"require one of %s with exact values, or limit the rule to other issuers with iss",
			iss, strings.Join(pins, ", "))
	}
	return nil
}

func distinctTagSets(endpoints []Endpoint) map[string]bool {
	out := map[string]bool{}
	for _, ep := range endpoints {
		for _, r := range ep.Rules {
			out[rules.TagKey(r.Tags)] = true
		}
	}
	return out
}
