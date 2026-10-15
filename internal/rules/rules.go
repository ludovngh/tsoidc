// Package rules maps verified token claims to the tailnet tag set a caller borrows.
// Everything here is pure: no I/O, no clock, no network.
package rules

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Claims is a verified token's payload.
type Claims map[string]any

// String reads a scalar string claim, empty if absent or not a string.
func (c Claims) String(name string) string {
	s, _ := c[name].(string)
	return s
}

// validTag is the shape Tailscale accepts for a tag name.
var validTag = regexp.MustCompile(`^tag:[A-Za-z0-9][A-Za-z0-9-]*$`)

// Rule maps a set of claim constraints to the tailnet tags a matching caller borrows.
// Tags are a closed set, never templated from a claim: see docs/ARCHITECTURE.md.
type Rule struct {
	Name string `yaml:"name"`

	// Claims are constraints ANDed together: every listed claim must be satisfied. The
	// values of one claim are ORed: any of them satisfies it. A claim may hold a scalar
	// ("sub") or a list ("groups"); both are handled.
	Claims map[string][]string `yaml:"claims"`

	// ClaimPaths constrains a claim nested inside a JSON object, which `claims` cannot
	// address. Each is ANDed with the rest, exactly like a `claims` entry.
	ClaimPaths []ClaimPath `yaml:"claimPaths"`

	// Tags is the tailnet identity a matching caller egresses as, e.g. ["tag:tsoidc-eng"].
	Tags []string `yaml:"tags"`
}

// ClaimPath constrains one nested claim. Path is a list of literal object keys, NOT a
// dotted or slash-separated string: claim names routinely contain both
// ("https://sts.amazonaws.com/", "https://example.com/roles"), so any separator would
// make `a.b` mean either the flat claim "a.b" or the nested "a" → "b" — a collision that
// silently picks a different rule, and so a different tag set. A list has no syntax to
// disagree about, and keeps every parser off the claim-to-tag decision.
type ClaimPath struct {
	Path   []string `yaml:"path"`
	Values []string `yaml:"values"`
}

// constraint is the ONE representation of a claim constraint that everything reads: a
// path of literal object keys, and the values any one of which satisfies it. A flat
// `claims` key is a one-segment path.
type constraint struct {
	path   []string
	values []string
}

// constraints normalises `claims` and `claimPaths` into the single form the matcher, the
// startup validation and the shared-issuer pin check all read. Nothing else may read
// Claims or ClaimPaths: two readers of one rule is how the pin check comes to believe a
// rule is pinned while the matcher accepts something wider.
func (r Rule) constraints() []constraint {
	out := make([]constraint, 0, len(r.Claims)+len(r.ClaimPaths))
	for name, vals := range r.Claims {
		out = append(out, constraint{path: []string{name}, values: vals})
	}
	for _, p := range r.ClaimPaths {
		out = append(out, constraint{path: p.Path, values: p.Values})
	}
	// Map iteration is random; every constraint is ANDed so order cannot change a
	// decision, but a stable order keeps validation errors reproducible.
	slices.SortFunc(out, func(a, b constraint) int { return slices.Compare(a.path, b.path) })
	return out
}

// values returns the values of a SINGLE-SEGMENT constraint. The issuer constraint and the
// shared-issuer customer pins are top-level only on purpose: a path that merely ends in a
// segment named "iss" is not the issuer constraint, and a nested path ending in
// "repository" does not pin GitHub's customer.
func (r Rule) values(claim string) ([]string, bool) {
	for _, c := range r.constraints() {
		if len(c.path) == 1 && c.path[0] == claim {
			return c.values, true
		}
	}
	return nil, false
}

// maxClaimPathDepth bounds how deep a constraint may address. No real issuer nests this
// far; the cap keeps a config typo from describing a walk nobody can read.
const maxClaimPathDepth = 8

// Validate rejects a rule that would match every token or name a malformed tag.
func (r Rule) Validate() error {
	cs := r.constraints()
	if len(cs) == 0 {
		return fmt.Errorf("claims must not be empty — a rule with no constraints matches every token")
	}
	for i, c := range cs {
		if err := validClaimPath(c.path); err != nil {
			return err
		}
		if len(c.values) == 0 {
			return fmt.Errorf("claim %q has no values", claimPathName(c.path))
		}
		// constraints are sorted, so a claim constrained twice — including once from claims
		// and once from claimPaths — sits next to itself.
		if i > 0 && slices.Equal(cs[i-1].path, c.path) {
			return fmt.Errorf("claim %q is constrained twice", claimPathName(c.path))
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
	cs := r.constraints()
	if len(cs) == 0 {
		return false // fail closed; Validate rejects this at load, belt and braces
	}
	for _, k := range cs {
		v, ok := resolve(c, k.path)
		if !ok || len(k.values) == 0 || !claimMatches(v, k.values) {
			return false
		}
	}
	return true
}

// resolve walks a path of literal object keys through a verified claim set. Every
// intermediate segment must be a JSON object: an array, a scalar, a null or a missing key
// stops the walk, and a constraint that does not resolve is a deny — so a nested
// constraint is satisfiable only by a token that actually carries that nesting.
//
// Deliberately no array indices. "0" the object key and 0 the array index are
// indistinguishable in YAML, and type confusion has no business in the decision that
// picks which tailnet identity a caller borrows.
func resolve(c Claims, path []string) (any, bool) {
	if len(path) == 0 {
		return nil, false
	}
	var cur any = map[string]any(c)
	for _, seg := range path {
		obj, isObject := cur.(map[string]any)
		if !isObject {
			return nil, false
		}
		v, present := obj[seg]
		if !present {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

func validClaimPath(path []string) error {
	if len(path) == 0 {
		return errors.New("claimPaths entry has no path")
	}
	if len(path) > maxClaimPathDepth {
		return fmt.Errorf("claim %q is more than %d segments deep", claimPathName(path), maxClaimPathDepth)
	}
	for _, seg := range path {
		if seg == "" {
			return fmt.Errorf("claim %q has an empty segment", claimPathName(path))
		}
		// A wildcard SEGMENT would let one rule address every member of an object at once,
		// which is a whole claim namespace rather than one claim. Invariant 10 keeps "*" to
		// the end of a value, where what it widens is visible.
		if strings.Contains(seg, "*") {
			return fmt.Errorf("claim %q: * is not allowed in a path segment", claimPathName(path))
		}
	}
	return nil
}

// claimPathName renders a path for an error message. Never parsed back: the list form is
// the syntax, and a message must not suggest a separator that does not exist.
func claimPathName(path []string) string {
	if len(path) == 1 {
		return path[0]
	}
	return fmt.Sprintf("%q", path)
}

// claimMatches handles the two shapes a JSON claim value takes in practice: a scalar
// ("sub": "alice@example.com") and a list ("groups": ["eng", "oncall"]).
func claimMatches(v any, allowed []string) bool {
	switch t := v.(type) {
	case string:
		return matchOne(t, allowed)
	case []any:
		return slices.ContainsFunc(t, func(e any) bool {
			s, ok := e.(string)
			return ok && matchOne(s, allowed)
		})
	}
	return false
}

// matchOne is exact match, or a trailing "*" prefix match ("repo:acme/*"). Deliberately
// not a full glob: this decides which identity a caller borrows, and a "*" in the middle
// of a pattern is a class of surprise a security decision should not carry.
func matchOne(val string, allowed []string) bool {
	return slices.ContainsFunc(allowed, func(a string) bool {
		if prefix, wild := strings.CutSuffix(a, "*"); wild {
			return strings.HasPrefix(val, prefix)
		}
		return val == a
	})
}

// TagKey is the stable identity of a tag SET: sorted and comma-joined. It keys the node
// pool, and it is also how Tailscale itself names a tagged node's identity, so two rules
// naming the same tags in a different order share one node rather than racing for two.
func TagKey(tags []string) string {
	return strings.Join(slices.Sorted(slices.Values(tags)), ",")
}

// CanMatchIssuer reports whether the rule's iss constraint, if any, admits iss.
func (r Rule) CanMatchIssuer(iss string) bool {
	allowed, constrained := r.values("iss")
	return !constrained || matchOne(iss, allowed) || matchOne(iss+"/", allowed)
}

// PinsExactly reports whether the top-level claim is constrained to exact values only.
func (r Rule) PinsExactly(claim string) bool {
	vals, ok := r.values(claim)
	return ok && len(vals) > 0 && !slices.ContainsFunc(vals, func(v string) bool { return strings.HasSuffix(v, "*") })
}
