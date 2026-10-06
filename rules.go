package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// validTag is the shape Tailscale accepts for a tag name.
var validTag = regexp.MustCompile(`^tag:[A-Za-z0-9][A-Za-z0-9-]*$`)

// Rule maps a set of claim constraints to the tailnet tags a matching caller borrows.
//
// Tags are a CLOSED set, written out here. It is tempting to template them from a claim
// ("tag:user-{{.email}}"), but a tag that the tailnet policy does not own cannot be
// applied — so a templated tag turns a config error into a runtime 502, and turns a
// claim an issuer controls into a request for privileges. Every identity this bridge can
// borrow is therefore visible in this file, and grantable in the policy file beside it.
type Rule struct {
	Name string `yaml:"name"`

	// Claims are constraints ANDed together: every listed claim must be satisfied. The
	// values of one claim are ORed: any of them satisfies it. A claim may hold a scalar
	// ("sub") or a list ("groups"); both are handled.
	Claims map[string][]string `yaml:"claims"`

	// Tags is the tailnet identity a matching caller egresses as, e.g. ["tag:tsoidc-eng"].
	Tags []string `yaml:"tags"`
}

func (r Rule) validate() error {
	if len(r.Claims) == 0 {
		return fmt.Errorf("claims must not be empty — a rule with no constraints matches every token")
	}
	for claim, vals := range r.Claims {
		if len(vals) == 0 {
			return fmt.Errorf("claim %q has no values", claim)
		}
	}
	if len(r.Tags) == 0 {
		return fmt.Errorf("tags must not be empty")
	}
	for _, t := range r.Tags {
		if !validTag.MatchString(t) {
			return fmt.Errorf("tag %q is not a tailnet tag (want tag:name, letters, digits and dashes)", t)
		}
	}
	return nil
}

// Match returns the first rule all of whose claim constraints the token satisfies.
// Rules are ordered and the first match wins; no match is a DENY — there is no default
// rule, because the absence of a mapping is the absence of an identity.
func Match(rules []Rule, c Claims) (Rule, bool) {
	for _, r := range rules {
		if r.matches(c) {
			return r, true
		}
	}
	return Rule{}, false
}

func (r Rule) matches(c Claims) bool {
	if len(r.Claims) == 0 {
		return false // fail closed; validate() rejects this at load, belt and braces
	}
	for claim, allowed := range r.Claims {
		if len(allowed) == 0 || !claimMatches(c[claim], allowed) {
			return false
		}
	}
	return true
}

// claimMatches handles the two shapes a claim value takes in practice: a scalar
// ("sub": "alice@example.com") and a list ("groups": ["eng", "oncall"]).
func claimMatches(v any, allowed []string) bool {
	switch t := v.(type) {
	case string:
		return matchOne(t, allowed)
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && matchOne(s, allowed) {
				return true
			}
		}
	case []string:
		for _, s := range t {
			if matchOne(s, allowed) {
				return true
			}
		}
	}
	return false
}

// matchOne is exact match, or a trailing "*" prefix match ("repo:acme/*"). Deliberately
// not a full glob: this decides which identity a caller borrows, and a "*" in the middle
// of a pattern is a class of surprise a security decision should not carry.
func matchOne(val string, allowed []string) bool {
	for _, a := range allowed {
		if p, ok := strings.CutSuffix(a, "*"); ok {
			if strings.HasPrefix(val, p) {
				return true
			}
			continue
		}
		if val == a {
			return true
		}
	}
	return false
}

// tagKey is the stable identity of a tag SET: sorted and comma-joined. It keys the node
// pool, and it is also how Tailscale itself names a tagged node's identity, so two rules
// naming the same tags in a different order share one node rather than racing for two.
func tagKey(tags []string) string {
	c := append([]string(nil), tags...)
	sort.Strings(c)
	return strings.Join(c, ",")
}
