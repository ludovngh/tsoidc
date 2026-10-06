package main

import (
	"regexp"
	"strings"
	"testing"
)

var rules = []Rule{
	{Name: "eng", Claims: map[string][]string{"groups": {"engineering"}}, Tags: []string{"tag:tsoidc-eng"}},
	{Name: "ci", Claims: map[string][]string{"sub": {"repo:acme/*"}, "iss": {"https://token.actions.githubusercontent.com"}}, Tags: []string{"tag:tsoidc-ci"}},
	{Name: "alice", Claims: map[string][]string{"email": {"alice@example.com"}}, Tags: []string{"tag:tsoidc-admin", "tag:tsoidc-eng"}},
}

func TestMatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims Claims
		want   string // rule name, "" = deny
	}{
		{"list claim", Claims{"groups": []any{"sales", "engineering"}}, "eng"},
		{"scalar claim", Claims{"email": "alice@example.com"}, "alice"},
		{"prefix, all claims satisfied", Claims{"sub": "repo:acme/infra:ref:main", "iss": "https://token.actions.githubusercontent.com"}, "ci"},
		{"prefix, one claim unsatisfied", Claims{"sub": "repo:acme/infra:ref:main", "iss": "https://evil.example.com"}, ""},
		{"prefix does not match a different org", Claims{"sub": "repo:other/infra", "iss": "https://token.actions.githubusercontent.com"}, ""},
		{"no claims at all", Claims{}, ""},
		{"claim present, value not allowed", Claims{"groups": []any{"marketing"}}, ""},
		{"wrong type", Claims{"groups": 42}, ""},
		{"first match wins", Claims{"groups": []any{"engineering"}, "email": "alice@example.com"}, "eng"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, ok := Match(rules, tc.claims)
			if tc.want == "" {
				if ok {
					t.Fatalf("expected deny, matched %q", r.Name)
				}
				return
			}
			if !ok || r.Name != tc.want {
				t.Fatalf("got %q (matched=%v), want %q", r.Name, ok, tc.want)
			}
		})
	}
}

func TestRuleValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule Rule
		ok   bool
	}{
		{"valid", Rule{Claims: map[string][]string{"sub": {"a"}}, Tags: []string{"tag:x"}}, true},
		{"no claims matches everything", Rule{Tags: []string{"tag:x"}}, false},
		{"claim with no values", Rule{Claims: map[string][]string{"sub": {}}, Tags: []string{"tag:x"}}, false},
		{"no tags", Rule{Claims: map[string][]string{"sub": {"a"}}}, false},
		{"tag missing prefix", Rule{Claims: map[string][]string{"sub": {"a"}}, Tags: []string{"eng"}}, false},
		{"two tags in one", Rule{Claims: map[string][]string{"sub": {"a"}}, Tags: []string{"tag:a,tag:b"}}, false},
		{"empty tag name", Rule{Claims: map[string][]string{"sub": {"a"}}, Tags: []string{"tag:"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.rule.validate(); (err == nil) != tc.ok {
				t.Fatalf("validate() = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// Two rules naming the same tags in a different order must share one node.
func TestTagKeyIsOrderIndependent(t *testing.T) {
	if a, b := tagKey([]string{"tag:b", "tag:a"}), tagKey([]string{"tag:a", "tag:b"}); a != b {
		t.Fatalf("%q != %q", a, b)
	}
}

func TestNodeHostname(t *testing.T) {
	got := nodeHostname("tsoidc", []string{"tag:tsoidc-eng", "tag:admin"})
	if !strings.HasPrefix(got, "tsoidc-admin-tsoidc-eng-") {
		t.Errorf("got %q, want the tags readable in it", got)
	}
	if again := nodeHostname("tsoidc", []string{"tag:admin", "tag:tsoidc-eng"}); again != got {
		t.Errorf("tag order changed the name: %q vs %q", again, got)
	}
}

// The name picks the state dir, so two tag sets must never share one.
func TestNodeHostnameIsUniquePerTagSet(t *testing.T) {
	long := strings.Repeat("x", 60)
	for _, pair := range [][2][]string{
		{{"tag:a-b"}, {"tag:a", "tag:b"}},
		{{"tag:Eng"}, {"tag:eng"}},
		{{"tag:" + long + "1"}, {"tag:" + long + "2"}},
	} {
		a, b := nodeHostname("tsoidc", pair[0]), nodeHostname("tsoidc", pair[1])
		if a == b {
			t.Errorf("%v and %v both named %q", pair[0], pair[1], a)
		}
		for _, name := range []string{a, b} {
			if len(name) > 63 || !regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`).MatchString(name) {
				t.Errorf("%q is not a valid hostname", name)
			}
		}
	}
}
