package main

import (
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const oauthSecret = "tskey-client-abc-123"

// minimal is the shortest command line that yields a valid config.
var minimal = []string{
	"--upstream", "http://api.tailnet.ts.net",
	"--issuer", "https://idp.example.com", "--audience", "tsoidc",
	"--allow", "sub=alice", "--tag", "tag:eng",
}

func env(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tsoidc.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseArgsFlagsOnly(t *testing.T) {
	args := append(minimal, "--allow", "groups=eng", "--allow", "groups=ops", "--tag", "tag:ci")
	cfg, _, err := parseArgs(args, env("TS_AUTHKEY", oauthSecret), io.Discard)
	if err != nil {
		t.Fatal(err)
	}

	if want := []IssuerConfig{{Issuer: "https://idp.example.com", Audiences: []string{"tsoidc"}}}; !reflect.DeepEqual(cfg.Issuers, want) {
		t.Errorf("issuers = %+v, want %+v", cfg.Issuers, want)
	}
	want := []Rule{{
		Name:   "cli",
		Claims: map[string][]string{"sub": {"alice"}, "groups": {"eng", "ops"}},
		Tags:   []string{"tag:eng", "tag:ci"},
	}}
	if !reflect.DeepEqual(cfg.Rules, want) {
		t.Errorf("rules = %+v, want %+v", cfg.Rules, want)
	}
	if cfg.Listen != "localhost:8080" {
		t.Errorf("listen = %q, want the loopback default", cfg.Listen)
	}
	if cfg.AuthKey != oauthSecret+"?preauthorized=true" {
		t.Errorf("auth key = %q", cfg.AuthKey)
	}
}

func TestParseArgsFlagsOverrideFile(t *testing.T) {
	path := writeConfig(t, `
listen: :9000
upstream: http://from-file.ts.net
idleTimeout: 1h
issuers:
  - issuer: https://idp.example.com
    audiences: [tsoidc]
rules:
  - name: eng
    claims: { groups: [eng] }
    tags: [tag:eng]
`)
	cfg, _, err := parseArgs([]string{"--config", path, "--upstream", "http://from-flag.ts.net"}, env("TS_AUTHKEY", oauthSecret), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstream != "http://from-flag.ts.net" {
		t.Errorf("upstream = %q, want the flag to win", cfg.Upstream)
	}
	if cfg.Listen != ":9000" || cfg.IdleTimeout != time.Hour {
		t.Errorf("listen = %q, idleTimeout = %v, want the file's values kept", cfg.Listen, cfg.IdleTimeout)
	}
	if cfg.HostnamePrefix != "tsoidc" {
		t.Errorf("hostnamePrefix = %q, want the default", cfg.HostnamePrefix)
	}
}

func TestParseArgsErrors(t *testing.T) {
	fileWithRules := `
upstream: http://api.ts.net
issuers: [{ issuer: "https://idp.example.com", audiences: [x] }]
rules:
  - { name: a, claims: { sub: [a] }, tags: [tag:a] }
  - { name: b, claims: { sub: [b] }, tags: [tag:b] }
`
	for _, tc := range []struct {
		name    string
		args    func(t *testing.T) []string
		authKey string
		want    string // substring of the error
	}{
		{"no credential", func(*testing.T) []string { return minimal }, "", "TS_AUTHKEY"},
		{"plain key, two tag sets", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, fileWithRules)}
		}, "tskey-auth-xyz", "cannot serve 2 distinct tag sets"},
		{"issuer in flags and file", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, fileWithRules), "--issuer", "https://other.example.com", "--audience", "x"}
		}, oauthSecret, "--issuer conflicts"},
		{"rule in flags and file", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, fileWithRules), "--allow", "sub=c", "--tag", "tag:c"}
		}, oauthSecret, "--allow/--tag conflict"},
		{"audience without issuer", func(*testing.T) []string {
			return []string{"--upstream", "http://api.ts.net", "--audience", "x", "--allow", "sub=a", "--tag", "tag:a"}
		}, oauthSecret, "--audience needs --issuer"},
		{"issuer without audience", func(*testing.T) []string {
			return []string{"--upstream", "http://api.ts.net", "--issuer", "https://idp.example.com", "--allow", "sub=a", "--tag", "tag:a"}
		}, oauthSecret, "at least one audience"},
		{"allow without tag", func(*testing.T) []string {
			return []string{"--upstream", "http://api.ts.net", "--issuer", "https://idp.example.com", "--audience", "x", "--allow", "sub=a"}
		}, oauthSecret, "tags must not be empty"},
		{"malformed allow", func(*testing.T) []string { return append(minimal, "--allow", "groups") }, oauthSecret, "want claim=value"},
		{"unknown key in file", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, "tailscale:\n  authKey: x\n")}
		}, oauthSecret, "field tailscale not found"},
		{"stray argument", func(*testing.T) []string { return append(minimal, "serve") }, oauthSecret, "unexpected argument"},
		{"unpinned rule on a shared issuer", func(*testing.T) []string {
			return []string{"--upstream", "http://api.ts.net", "--issuer", "https://token.actions.githubusercontent.com", "--audience", "x",
				"--allow", "sub=repo:acme/api:ref:refs/heads/main", "--tag", "tag:ci"}
		}, oauthSecret, "signs for all of its users"},
		{"unpinned rule on a slug-named issuer", func(*testing.T) []string {
			return []string{"--upstream", "http://api.ts.net", "--issuer", "https://oidc.vercel.com/acme", "--audience", "https://vercel.com/acme",
				"--allow", "environment=production", "--tag", "tag:ci"}
		}, oauthSecret, "require one of owner_id"},
		{"endpoints and a top-level upstream", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, endpointsFile(`api.example.com`, `b.example.com`)), "--upstream", "http://api.ts.net"}
		}, oauthSecret, "go inside each endpoint"},
		{"top-level host", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, "host: api.example.com\n")}
		}, oauthSecret, "host only applies"},
		{"endpoint without host", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, endpointsFile(`""`, `b.example.com`))}
		}, oauthSecret, "is not a hostname"},
		{"endpoint host with a port", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, endpointsFile(`"api.example.com:443"`, `b.example.com`))}
		}, oauthSecret, "is not a hostname"},
		{"endpoint host used twice", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, endpointsFile(`api.example.com`, `API.example.com`))}
		}, oauthSecret, "used twice"},
		{"invalid endpoint names itself", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, strings.Replace(endpointsFile(`a.example.com`, `b.example.com`), "audiences: [b]", "audiences: []", 1))}
		}, oauthSecret, "endpoints[1] (b.example.com): issuers[0]"},
		{"endpoint listen without a port", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, withListen(endpointsFile(`a.example.com`, `b.example.com`), "localhost"))}
		}, oauthSecret, "endpoints[1] (b.example.com): listen \"localhost\" is not host:port"},
		{"plain key, tag sets across endpoints", func(t *testing.T) []string {
			return []string{"--config", writeConfig(t, endpointsFile(`a.example.com`, `b.example.com`))}
		}, "tskey-auth-xyz", "cannot serve 2 distinct tag sets"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseArgs(tc.args(t), env("TS_AUTHKEY", tc.authKey), io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestParseArgsUsage(t *testing.T) {
	if _, _, err := parseArgs([]string{"-h"}, env(), io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: err = %v, want flag.ErrHelp", err)
	}
	if _, _, err := parseArgs([]string{"--nope"}, env(), io.Discard); !errors.Is(err, errUsage) {
		t.Errorf("unknown flag: err = %v, want errUsage", err)
	}
}

func TestAuthKeyFromEnv(t *testing.T) {
	if got := authKeyFromEnv(env("TS_CLIENT_SECRET", "s", "TS_AUTHKEY", "k")); got != "k" {
		t.Errorf("got %q, want TS_AUTHKEY to take precedence", got)
	}
	if got := authKeyFromEnv(env("TS_CLIENT_SECRET", "s")); got != "s" {
		t.Errorf("got %q, want TS_CLIENT_SECRET as a fallback", got)
	}
}

func TestWithPreauthorized(t *testing.T) {
	for in, want := range map[string]string{
		"tskey-auth-xyz":                     "tskey-auth-xyz",
		"tskey-client-x":                     "tskey-client-x?preauthorized=true",
		"tskey-client-x?ephemeral=true":      "tskey-client-x?ephemeral=true&preauthorized=true",
		"tskey-client-x?preauthorized=false": "tskey-client-x?preauthorized=false",
		"":                                   "",
	} {
		if got := withPreauthorized(in); got != want {
			t.Errorf("withPreauthorized(%q) = %q, want %q", in, got, want)
		}
	}
}

// endpointsFile is a config with two endpoints on the given hosts, with different tags.
func endpointsFile(hostA, hostB string) string {
	return `
endpoints:
  - host: ` + hostA + `
    upstream: http://a.ts.net
    issuers: [{ issuer: "https://idp.example.com", audiences: [a] }]
    rules: [{ name: a, claims: { sub: [a] }, tags: [tag:a] }]
  - host: ` + hostB + `
    upstream: http://b.ts.net
    issuers: [{ issuer: "https://idp.example.com", audiences: [b] }]
    rules: [{ name: b, claims: { sub: [b] }, tags: [tag:b] }]
`
}

// withListen gives the second endpoint of an endpointsFile its own listen address.
func withListen(file, addr string) string {
	return strings.Replace(file, "upstream: http://b.ts.net", "upstream: http://b.ts.net\n    listen: "+addr, 1)
}

func TestListeners(t *testing.T) {
	file := "listen: :8080\n" + withListen(endpointsFile("a.example.com", "b.example.com"), ":8081")
	cfg, _, err := parseArgs([]string{"--config", writeConfig(t, file)}, env("TS_AUTHKEY", oauthSecret), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	hosts := map[string][]string{}
	for addr, eps := range cfg.listeners() {
		for _, ep := range eps {
			hosts[addr] = append(hosts[addr], ep.Host)
		}
	}
	if want := map[string][]string{":8080": {"a.example.com"}, ":8081": {"b.example.com"}}; !reflect.DeepEqual(hosts, want) {
		t.Errorf("listeners = %v, want %v", hosts, want)
	}

	// The process's own listener stays, for the health check, with no endpoint left on it.
	cfg.Endpoints[0].Listen = ":8082"
	if got := listenAddrs(cfg); !reflect.DeepEqual(got, []string{":8080", ":8081", ":8082"}) {
		t.Errorf("listenAddrs = %v", got)
	}
}

func TestParseArgsEndpoints(t *testing.T) {
	cfg, _, err := parseArgs([]string{"--config", writeConfig(t, endpointsFile("A.example.com", "b.example.com"))}, env("TS_AUTHKEY", oauthSecret), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	eps := cfg.endpoints()
	if len(eps) != 2 || eps[0].Host != "a.example.com" || eps[1].Host != "b.example.com" {
		t.Fatalf("endpoints = %+v, want hosts a.example.com and b.example.com, lowercased", eps)
	}
	if eps[1].upstreamURL == nil || eps[1].upstreamURL.Host != "b.ts.net" {
		t.Errorf("endpoint b upstream = %v, want b.ts.net", eps[1].upstreamURL)
	}
}

// The example in the repo is documentation; it must stay a valid config.
func TestExampleConfigIsValid(t *testing.T) {
	cfg, _, err := parseArgs([]string{"--config", "tsoidc.example.yaml"}, env("TS_AUTHKEY", oauthSecret), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Rules) != 4 || len(cfg.Issuers) != 2 {
		t.Fatalf("got %d rules and %d issuers, want 4 and 2", len(cfg.Rules), len(cfg.Issuers))
	}
	// The example's claimPaths rule is live, not commented, so this asserts the key
	// decodes under KnownFields(true) rather than only that the file still parses.
	if got := cfg.Rules[3].ClaimPaths; len(got) != 1 || len(got[0].Path) != 3 {
		t.Errorf("claimPaths in the example did not decode: %+v", got)
	}
}

// --check lints a config where the Tailscale secret is not available, but still runs
// the credential checks when it is.
func TestParseArgsCheck(t *testing.T) {
	twoTagSets := writeConfig(t, endpointsFile("a.example.com", "b.example.com"))
	for _, tc := range []struct {
		name    string
		args    []string
		authKey string
		want    string // substring of the error; "" = valid
	}{
		{"valid, no credential", []string{"--check", "--config", twoTagSets}, "", ""},
		{"invalid, no credential", append([]string{"--check"}, "--upstream", "http://api.ts.net", "--issuer", "https://idp.example.com", "--allow", "sub=a", "--tag", "tag:a"), "", "at least one audience"},
		{"plain key, two tag sets", []string{"--check", "--config", twoTagSets}, "tskey-auth-xyz", "cannot serve 2 distinct tag sets"},
		{"serving still needs a credential", []string{"--config", twoTagSets}, "", "TS_AUTHKEY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseArgs(tc.args, env("TS_AUTHKEY", tc.authKey), io.Discard)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// --version answers without a config or credential, so it works on any image.
func TestParseArgsVersion(t *testing.T) {
	_, opts, err := parseArgs([]string{"--version"}, env(), io.Discard)
	if err != nil || !opts.version {
		t.Fatalf("parseArgs(--version) = %+v, %v; want the version requested and no error", opts, err)
	}
}
