package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Claims is a verified token's payload.
type Claims map[string]any

// String reads a scalar string claim, empty if absent or not a string.
func (c Claims) String(name string) string {
	s, _ := c[name].(string)
	return s
}

// Verifier verifies bearer tokens against a fixed set of issuers. One verifier is built
// per (issuer, audience) pair: go-oidc binds a verifier to a single audience, and
// accepting a list by trying each keeps the audience check ON rather than skipping it.
type Verifier struct {
	byIssuer map[string][]*oidc.IDTokenVerifier
}

// NewVerifier performs OIDC discovery for each issuer (JWKS is fetched and cached by
// go-oidc, and re-fetched on key rotation). Discovery failing at boot is fatal by
// design: a bridge that starts without being able to verify anything is worse than one
// that does not start.
func NewVerifier(ctx context.Context, issuers []IssuerConfig) (*Verifier, error) {
	v := &Verifier{byIssuer: make(map[string][]*oidc.IDTokenVerifier, len(issuers))}
	for _, ic := range issuers {
		provider, err := oidc.NewProvider(ctx, ic.Issuer)
		if err != nil {
			return nil, fmt.Errorf("discover %s: %w", ic.Issuer, err)
		}
		for _, aud := range ic.Audiences {
			v.byIssuer[ic.Issuer] = append(v.byIssuer[ic.Issuer], provider.Verifier(&oidc.Config{ClientID: aud}))
		}
	}
	return v, nil
}

// Verify returns the claims of a token signed by a configured issuer and bound to one of
// its audiences. The issuer is read from the UNVERIFIED payload only to pick which
// verifier to use — the chosen verifier then checks the signature, the issuer and the
// audience for real, so a forged `iss` selects a verifier that rejects the token.
func (v *Verifier) Verify(ctx context.Context, raw string) (Claims, error) {
	iss, err := unverifiedIssuer(raw)
	if err != nil {
		return nil, err
	}
	verifiers := v.byIssuer[iss]
	if len(verifiers) == 0 {
		return nil, fmt.Errorf("unknown issuer %q", iss)
	}

	var lastErr error
	for _, ver := range verifiers {
		tok, err := ver.Verify(ctx, raw)
		if err != nil {
			lastErr = err
			continue
		}
		var claims Claims
		if err := tok.Claims(&claims); err != nil {
			return nil, fmt.Errorf("decode claims: %w", err)
		}
		return claims, nil
	}
	return nil, lastErr
}

// unverifiedIssuer reads `iss` out of the JWT payload without checking anything.
func unverifiedIssuer(raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("malformed JWT payload")
	}
	var p struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Iss == "" {
		return "", fmt.Errorf("JWT has no issuer")
	}
	return p.Iss, nil
}
