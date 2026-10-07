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
	{Name: "cursor", Claims: map[string][]string{"team_id": {"123"}, "iss": {"https://api.cursor.com"}}, Tags: []string{"tag:tsoidc-agent"}},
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
		{"conditional claim present", Claims{"team_id": "123", "iss": "https://api.cursor.com"}, "cursor"},
		// team_id is conditional: a personal Cursor account's token omits it, and a rule
		// that requires it must deny rather than fall through to the org's identity.
		{"conditional claim absent", Claims{"cloud_agent_id": "bc_1", "iss": "https://api.cursor.com"}, ""},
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

// A nested constraint is satisfiable only by a token that carries that nesting: a path
// that does not resolve, resolves to an object, or resolves to a non-string scalar is a
// deny, so adding one to a rule narrows it and can never widen it.
func TestMatchClaimPath(t *testing.T) {
	const awsNS = "https://sts.amazonaws.com/"
	path := func(segs []string, vals ...string) []Rule {
		return []Rule{{Name: "nested", ClaimPaths: []ClaimPath{{Path: segs, Values: vals}}, Tags: []string{"tag:x"}}}
	}

	for _, tc := range []struct {
		name   string
		rules  []Rule
		claims Claims
		want   bool
	}{
		{"resolves to a matching string", path([]string{"a", "b"}, "x"), Claims{"a": map[string]any{"b": "x"}}, true},

		{"path does not resolve", path([]string{"a", "c"}, "x"), Claims{"a": map[string]any{"b": "x"}}, false},
		{"parent claim absent", path([]string{"a", "b"}, "x"), Claims{"z": map[string]any{"b": "x"}}, false},
		{"path resolves to an object", path([]string{"a", "b"}, "x"), Claims{"a": map[string]any{"b": map[string]any{"c": "x"}}}, false},
		{"path resolves to a number", path([]string{"a", "b"}, "42"), Claims{"a": map[string]any{"b": float64(42)}}, false},
		{"path resolves to a bool", path([]string{"a", "b"}, "true"), Claims{"a": map[string]any{"b": true}}, false},
		{"path resolves to null", path([]string{"a", "b"}, ""), Claims{"a": map[string]any{"b": nil}}, false},
		{"intermediate segment is a scalar", path([]string{"a", "b"}, "x"), Claims{"a": "x"}, false},
		{"intermediate segment is an array", path([]string{"a", "b"}, "x"), Claims{"a": []any{"x"}}, false},
		{"leaf list is ORed like a flat claim", path([]string{"a", "roles"}, "admin"), Claims{"a": map[string]any{"roles": []any{"reader", "admin"}}}, true},
		{"leaf list skips non-string elements", path([]string{"a", "roles"}, "admin"), Claims{"a": map[string]any{"roles": []any{42, "admin"}}}, true},
		{"no segment addresses an array index", path([]string{"a", "0"}, "x"), Claims{"a": []any{"x"}}, false},

		// A resolved value is never stringified, so no value pattern can match an object.
		// fmt.Sprint on one yields "map[b:x]", which "map[*" would match — and that one
		// trailing wildcard would hand a rule's tags to every token with the claim present.
		{"object does not match map[*", path([]string{"a", "b"}, "map[*"), Claims{"a": map[string]any{"b": map[string]any{"c": "x"}}}, false},
		{"object does not match bare *", path([]string{"a", "b"}, "*"), Claims{"a": map[string]any{"b": map[string]any{"c": "x"}}}, false},
		{"object does not match {*", path([]string{"a", "b"}, "{*"), Claims{"a": map[string]any{"b": map[string]any{"c": "x"}}}, false},
		{"number does not match a wildcard", path([]string{"a", "b"}, "*"), Claims{"a": map[string]any{"b": float64(1234567890123456789)}}, false},

		{
			"nested wildcard matches the right function",
			path([]string{awsNS, "lambda_source_function_arn"}, "arn:aws:lambda:us-east-1:123456789012:function:*"),
			Claims{awsNS: map[string]any{"lambda_source_function_arn": "arn:aws:lambda:us-east-1:123456789012:function:process-data"}},
			true,
		},
		{
			"nested wildcard denies another account",
			path([]string{awsNS, "lambda_source_function_arn"}, "arn:aws:lambda:us-east-1:123456789012:function:*"),
			Claims{awsNS: map[string]any{"lambda_source_function_arn": "arn:aws:lambda:us-east-1:111122223333:function:other"}},
			false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := Match(tc.rules, tc.claims); ok != tc.want {
				t.Fatalf("matched = %v, want %v", ok, tc.want)
			}
		})
	}
}

// TSO-14's success condition: two tokens from one IAM role, identical but for the nested
// claim, must land on different sides of the decision.
func TestClaimPathSeparatesTwoAWSFunctions(t *testing.T) {
	const awsNS = "https://sts.amazonaws.com/"
	const role = "arn:aws:iam::123456789012:role/DataProcessingRole"

	rules := []Rule{{
		Name:       "aws-one-lambda",
		Claims:     map[string][]string{"sub": {role}},
		ClaimPaths: []ClaimPath{{Path: []string{awsNS, "lambda_source_function_arn"}, Values: []string{"arn:aws:lambda:us-east-1:123456789012:function:process-data"}}},
		Tags:       []string{"tag:tsoidc-data"},
	}}
	token := func(fn string) Claims {
		return Claims{"sub": role, awsNS: map[string]any{
			"aws_account":                "123456789012",
			"lambda_source_function_arn": "arn:aws:lambda:us-east-1:123456789012:function:" + fn,
		}}
	}

	if _, ok := Match(rules, token("process-data")); !ok {
		t.Error("the named function was denied")
	}
	if r, ok := Match(rules, token("exfiltrate")); ok {
		t.Errorf("another function in the same role matched %q", r.Name)
	}
}

func TestRuleValidateClaimPath(t *testing.T) {
	rule := func(paths ...ClaimPath) Rule {
		return Rule{Claims: map[string][]string{"sub": {"a"}}, ClaimPaths: paths, Tags: []string{"tag:x"}}
	}
	deep := make([]string, maxClaimPathDepth+1)
	for i := range deep {
		deep[i] = "a"
	}

	for _, tc := range []struct {
		name string
		rule Rule
		ok   bool
	}{
		{"valid nested path", rule(ClaimPath{Path: []string{"a", "b"}, Values: []string{"x"}}), true},
		{"path at the depth cap", rule(ClaimPath{Path: deep[:maxClaimPathDepth], Values: []string{"x"}}), true},
		{"only a nested path, no flat claims", Rule{ClaimPaths: []ClaimPath{{Path: []string{"a", "b"}, Values: []string{"x"}}}, Tags: []string{"tag:x"}}, true},

		{"no claims and no paths", Rule{Tags: []string{"tag:x"}}, false},
		{"empty path", rule(ClaimPath{Values: []string{"x"}}), false},
		{"empty segment", rule(ClaimPath{Path: []string{"a", ""}, Values: []string{"x"}}), false},
		{"wildcard segment", rule(ClaimPath{Path: []string{"a", "*"}, Values: []string{"x"}}), false},
		{"wildcard inside a segment", rule(ClaimPath{Path: []string{"a", "b*c"}, Values: []string{"x"}}), false},
		{"no values", rule(ClaimPath{Path: []string{"a", "b"}}), false},
		{"deeper than the cap", rule(ClaimPath{Path: deep, Values: []string{"x"}}), false},
		{"same path twice", rule(
			ClaimPath{Path: []string{"a", "b"}, Values: []string{"x"}},
			ClaimPath{Path: []string{"a", "b"}, Values: []string{"y"}},
		), false},
		{"one-segment path duplicates a claims key", rule(ClaimPath{Path: []string{"sub"}, Values: []string{"b"}}), false},
		{"empty flat claim name", Rule{Claims: map[string][]string{"": {"a"}}, Tags: []string{"tag:x"}}, false},
		{"wildcard in a flat claim name", Rule{Claims: map[string][]string{"a*": {"a"}}, Tags: []string{"tag:x"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.rule.validate(); (err == nil) != tc.ok {
				t.Fatalf("validate() = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// Every reader of a rule must see the same constraints, or the startup pin check and the
// matcher can disagree about what a rule allows.
func TestConstraintsCoverBothFormsOnce(t *testing.T) {
	r := Rule{
		Claims:     map[string][]string{"sub": {"a"}, "iss": {"https://idp.example.com"}},
		ClaimPaths: []ClaimPath{{Path: []string{"x", "y"}, Values: []string{"z"}}},
		Tags:       []string{"tag:x"},
	}
	if got := len(r.constraints()); got != 3 {
		t.Fatalf("constraints() has %d entries, want 3", got)
	}
	if vals, ok := r.values("iss"); !ok || len(vals) != 1 || vals[0] != "https://idp.example.com" {
		t.Errorf(`values("iss") = %v, %v`, vals, ok)
	}
	if _, ok := r.values("y"); ok {
		t.Error(`values("y") resolved a nested path's last segment as a top-level claim`)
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
