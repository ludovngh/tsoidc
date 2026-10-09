package main

import (
	"strings"
	"testing"
)

// A nested path is not a shared-issuer pin. Matching on a path's last segment would let a
// rule constraining some other object's "repository" member pass GitHub's pin check while
// matching every repository on GitHub.
func TestNestedPathIsNotASharedIssuerPin(t *testing.T) {
	github := []IssuerConfig{{Issuer: "https://token.actions.githubusercontent.com", Audiences: []string{"x"}}}

	nested := Rule{
		Name:       "nested-pin",
		ClaimPaths: []ClaimPath{{Path: []string{"x", "repository"}, Values: []string{"acme/api"}}},
		Tags:       []string{"tag:x"},
	}
	if err := nested.pinsSharedIssuers(github); err == nil {
		t.Error("a nested path ending in repository passed GitHub's pin check")
	}

	// The same nested constraint is fine once the customer claim is pinned at the top level.
	pinned := nested
	pinned.Claims = map[string][]string{"repository_owner_id": {"1234567"}}
	if err := pinned.pinsSharedIssuers(github); err != nil {
		t.Errorf("pinned rule rejected: %v", err)
	}
}

// sharedIssuers pins are matched as single-segment claims, so each must be one.
func TestSharedIssuerPinsAreSingleSegmentClaims(t *testing.T) {
	for _, table := range []map[string][]string{sharedIssuers, slugIssuers} {
		for iss, pins := range table {
			for _, pin := range pins {
				if err := validClaimPath([]string{pin}); err != nil {
					t.Errorf("%s pin %q: %v", iss, pin, err)
				}
			}
		}
	}
}

// A slugIssuers prefix must end in "/", or it would also claim a lookalike host.
func TestSlugIssuerPrefixesEndInSlash(t *testing.T) {
	for prefix := range slugIssuers {
		if !strings.HasSuffix(prefix, "/") {
			t.Errorf("%s does not end in /", prefix)
		}
	}
}

func TestPinsSharedIssuers(t *testing.T) {
	const github = "https://token.actions.githubusercontent.com"
	const anthropic = "https://identity.anthropic.com/agents"
	const idp = "https://idp.example.com"
	issuers := func(urls ...string) []IssuerConfig {
		out := make([]IssuerConfig, len(urls))
		for i, u := range urls {
			out[i] = IssuerConfig{Issuer: u, Audiences: []string{"x"}}
		}
		return out
	}

	for _, tc := range []struct {
		name    string
		issuers []IssuerConfig
		claims  map[string][]string
		ok      bool
	}{
		{"github, sub prefix only", issuers(github), map[string][]string{"sub": {"repo:acme/*"}}, false},
		{"github, owner pinned", issuers(github), map[string][]string{"repository_owner": {"acme"}}, true},
		{"github, owner id pinned", issuers(github), map[string][]string{"repository_owner_id": {"1234"}}, true},
		{"github, owner as a prefix", issuers(github), map[string][]string{"repository_owner": {"acme*"}}, false},
		{"github, one exact and one prefix owner", issuers(github), map[string][]string{"repository_owner": {"acme", "ac*"}}, false},
		{"github with a trailing slash", issuers(github + "/"), map[string][]string{"sub": {"repo:acme/x"}}, false},
		{"github enterprise, nothing pinned", issuers(github + "/acme"), map[string][]string{"ref": {"refs/heads/main"}}, false},
		{"github enterprise, owner id pinned", issuers(github + "/acme"), map[string][]string{"repository_owner_id": {"1234"}}, true},
		{"github enterprise, iss pinned to the enterprise", issuers(github + "/acme"), map[string][]string{"iss": {github + "/acme"}, "ref": {"refs/heads/main"}}, false},
		{"another issuer's rule, limited by iss", issuers(github, idp), map[string][]string{"iss": {idp}, "groups": {"eng"}}, true},
		{"another issuer's rule, not limited", issuers(github, idp), map[string][]string{"groups": {"eng"}}, false},
		{"iss names github, nothing pinned", issuers(github, idp), map[string][]string{"iss": {github}, "ref": {"refs/heads/main"}}, false},
		{"iss prefix covers github", issuers(github), map[string][]string{"iss": {"https://*"}, "ref": {"refs/heads/main"}}, false},
		{"no shared issuer", issuers(idp), map[string][]string{"sub": {"alice"}}, true},
		{"google, service account pinned", issuers("https://accounts.google.com"), map[string][]string{"email": {"ci@acme.iam.gserviceaccount.com"}}, true},
		{"google, workspace by prefix", issuers("https://accounts.google.com"), map[string][]string{"hd": {"acme*"}}, false},
		{"gitlab, project path pinned", issuers("https://gitlab.com"), map[string][]string{"project_path": {"acme/api"}}, true},

		{"anthropic, iss and tenant pinned", issuers(anthropic), map[string][]string{"iss": {anthropic}, "tenant": {"org_01Hx"}}, true},
		{"anthropic, channel but no tenant", issuers(anthropic), map[string][]string{"iss": {anthropic}, "slack_channel_id": {"C01MZ4KVNXRT"}}, false},
		{"anthropic, tenant by prefix", issuers(anthropic), map[string][]string{"tenant": {"org_*"}}, false},
		{"anthropic, subject prefix carries the org but is not a pin", issuers(anthropic), map[string][]string{"sub": {"wimse://identity.anthropic.com/org/org_01Hx/agent/*"}}, false},
		{"anthropic, nothing pinned", issuers(anthropic), map[string][]string{"agent_id": {"cagt_1"}}, false},
		{"anthropic, tenant pinned", issuers(anthropic), map[string][]string{"tenant": {"org_1"}}, true},
		{"anthropic, exact subject pinned", issuers(anthropic), map[string][]string{"sub": {"wimse://identity.anthropic.com/org/org_1/agent/cagt_1"}}, true},
		// Anthropic offers a subject prefix as the weaker of its two forms, but a prefix
		// one segment shorter is every organization, so only an exact value pins here.
		{"anthropic, subject prefix", issuers(anthropic), map[string][]string{"sub": {"wimse://identity.anthropic.com/org/org_1/agent/*"}}, false},
		{"anthropic with a trailing slash", issuers(anthropic + "/"), map[string][]string{"agent_id": {"cagt_1"}}, false},
		{"cursor, nothing pinned", issuers("https://api.cursor.com"), map[string][]string{"cloud_agent_id": {"bc_1"}}, false},
		{"cursor, team pinned", issuers("https://api.cursor.com"), map[string][]string{"team_id": {"123"}}, true},
		{"devin, nothing pinned", issuers("https://app.devin.ai"), map[string][]string{"devin_id": {"7"}}, false},
		{"devin, org pinned", issuers("https://app.devin.ai"), map[string][]string{"org_id": {"a67b8de8"}}, true},
		{"deno, nothing pinned", issuers("https://oidc.deno.com"), map[string][]string{"app_slug": {"astro-app"}}, false},
		{"deno, org pinned", issuers("https://oidc.deno.com"), map[string][]string{"org_id": {"729adb8f"}}, true},
		// Deno's and Vercel's own docs say the claims follow a rename, so a released slug
		// re-registered by someone else would match a rule that pinned it.
		{"deno, org slug is not a pin", issuers("https://oidc.deno.com"), map[string][]string{"org_slug": {"deno"}}, false},
		{"modal, nothing pinned", issuers("https://oidc.modal.com"), map[string][]string{"app_name": {"etl"}}, false},
		{"modal, workspace pinned", issuers("https://oidc.modal.com"), map[string][]string{"workspace_id": {"ac-12345abcd"}}, true},
		{"e2b, subject prefix only", issuers("https://id.e2b.dev"), map[string][]string{"sub": {"spiffe://id.e2b.dev/p_1/*"}}, false},
		{"e2b, project pinned", issuers("https://id.e2b.dev"), map[string][]string{"project_id": {"p_1"}}, true},
		{"vercel global, nothing pinned", issuers("https://oidc.vercel.com"), map[string][]string{"environment": {"production"}}, false},
		{"vercel global, owner pinned", issuers("https://oidc.vercel.com"), map[string][]string{"owner_id": {"team_7Gw5"}}, true},
		{"vercel global, owner slug is not a pin", issuers("https://oidc.vercel.com"), map[string][]string{"owner": {"acme"}}, false},
		// Team issuer mode names the team by slug, so a slug released by a rename gives
		// whoever registers it next this exact issuer and the default aud.
		{"vercel team mode, nothing pinned", issuers("https://oidc.vercel.com/acme"), map[string][]string{"environment": {"production"}}, false},
		{"vercel team mode, owner slug is not a pin", issuers("https://oidc.vercel.com/acme"), map[string][]string{"owner": {"acme"}}, false},
		{"vercel team mode, owner pinned", issuers("https://oidc.vercel.com/acme"), map[string][]string{"owner_id": {"team_7Gw5"}}, true},
		{"vercel team mode with a trailing slash", issuers("https://oidc.vercel.com/acme/"), map[string][]string{"environment": {"production"}}, false},
		{"vercel team mode, iss pinned to the team", issuers("https://oidc.vercel.com/acme"), map[string][]string{"iss": {"https://oidc.vercel.com/acme"}, "environment": {"production"}}, false},
		{"fly, nothing pinned", issuers("https://oidc.fly.io/acme"), map[string][]string{"app_name": {"api"}}, false},
		{"fly, org name is not a pin", issuers("https://oidc.fly.io/acme"), map[string][]string{"org_name": {"acme"}}, false},
		{"fly, org pinned", issuers("https://oidc.fly.io/acme"), map[string][]string{"org_id": {"1234"}}, true},
		{"a lookalike host is not fly", issuers("https://oidc.fly.io.example.com"), map[string][]string{"sub": {"alice"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Rule{Claims: tc.claims, Tags: []string{"tag:x"}}.pinsSharedIssuers(tc.issuers)
			if (err == nil) != tc.ok {
				t.Fatalf("pinsSharedIssuers() = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && !strings.Contains(err.Error(), "signs for all of its users") {
				t.Errorf("error %q does not say why", err)
			}
		})
	}
}
