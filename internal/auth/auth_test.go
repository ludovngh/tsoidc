package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/ludovngh/tsoidc/internal/config"
)

// testIssuer is an OIDC provider in a box: discovery, a JWKS, and a signing key.
type testIssuer struct {
	*httptest.Server
	key *rsa.PrivateKey
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	is := &testIssuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                is.URL,
			"jwks_uri":                              is.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	is.Server = httptest.NewServer(mux)
	t.Cleanup(is.Close)
	return is
}

// sign returns a JWT with claims, signed by this issuer's key. Defaults: iss is this
// issuer, aud is "tsoidc", and it expires in an hour.
func (is *testIssuer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	full := map[string]any{"iss": is.URL, "aud": "tsoidc", "sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range claims {
		full[k] = v
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: is.key, KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(full)
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestVerify(t *testing.T) {
	trusted, other := newTestIssuer(t), newTestIssuer(t)
	v, err := NewVerifier(context.Background(), []config.Issuer{
		{Issuer: trusted.URL, Audiences: []string{"other-service", "tsoidc"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		token string
		ok    bool
	}{
		{"valid", trusted.sign(t, nil), true},
		{"second configured audience", trusted.sign(t, map[string]any{"aud": "other-service"}), true},
		{"audience not configured", trusted.sign(t, map[string]any{"aud": "someone-else"}), false},
		{"expired", trusted.sign(t, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}), false},
		{"issuer not configured", other.sign(t, nil), false},
		// Claims to come from the trusted issuer, but is signed with another key. The
		// unverified iss picks the verifier; the signature check must still fail.
		{"forged issuer", other.sign(t, map[string]any{"iss": trusted.URL}), false},
		{"no issuer", trusted.sign(t, map[string]any{"iss": ""}), false},
		{"not a JWT", "not-a-jwt", false},
		{"garbage payload", "a.!!!.c", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := v.Verify(context.Background(), tc.token)
			if tc.ok != (err == nil) {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if tc.ok && claims.String("sub") != "alice" {
				t.Fatalf("sub = %q, want alice", claims.String("sub"))
			}
		})
	}
}

func TestNewVerifierFailsWhenDiscoveryFails(t *testing.T) {
	is := newTestIssuer(t)
	is.Close()
	if _, err := NewVerifier(context.Background(), []config.Issuer{{Issuer: is.URL, Audiences: []string{"x"}}}); err == nil {
		t.Fatal("started without being able to verify anything")
	}
}
