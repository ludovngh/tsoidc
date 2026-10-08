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
	for iss, pins := range sharedIssuers {
		for _, pin := range pins {
			if err := validClaimPath([]string{pin}); err != nil {
				t.Errorf("%s pin %q: %v", iss, pin, err)
			}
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
		{"another issuer's rule, limited by iss", issuers(github, idp), map[string][]string{"iss": {idp}, "groups": {"eng"}}, true},
		{"another issuer's rule, not limited", issuers(github, idp), map[string][]string{"groups": {"eng"}}, false},
		{"iss names github, nothing pinned", issuers(github, idp), map[string][]string{"iss": {github}, "ref": {"refs/heads/main"}}, false},
		{"iss prefix covers github", issuers(github), map[string][]string{"iss": {"https://*"}, "ref": {"refs/heads/main"}}, false},
		{"no shared issuer", issuers(idp), map[string][]string{"sub": {"alice"}}, true},
		{"google, service account pinned", issuers("https://accounts.google.com"), map[string][]string{"email": {"ci@acme.iam.gserviceaccount.com"}}, true},
		{"google, workspace by prefix", issuers("https://accounts.google.com"), map[string][]string{"hd": {"acme*"}}, false},
		{"gitlab, project path pinned", issuers("https://gitlab.com"), map[string][]string{"project_path": {"acme/api"}}, true},
		{"anthropic, tenant pinned", issuers(anthropic), map[string][]string{"iss": {anthropic}, "tenant": {"org_01Hx"}}, true},
		{"anthropic, channel but no tenant", issuers(anthropic), map[string][]string{"iss": {anthropic}, "slack_channel_id": {"C01MZ4KVNXRT"}}, false},
		{"anthropic, tenant by prefix", issuers(anthropic), map[string][]string{"tenant": {"org_*"}}, false},
		{"anthropic, subject prefix carries the org but is not a pin", issuers(anthropic), map[string][]string{"sub": {"wimse://identity.anthropic.com/org/org_01Hx/agent/*"}}, false},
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
