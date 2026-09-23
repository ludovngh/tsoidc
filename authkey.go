package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/oauth2/clientcredentials"
)

// KeyMinter creates short-lived, tagged auth keys through the Tailscale API.
//
// This is what makes one process able to wear many identities: a node's tags are fixed
// when its auth key is created, so serving N tag sets means minting N keys. The OAuth
// client needs the `auth_keys` scope and must be allowed to apply every tag any rule
// names (tagOwners in the tailnet policy file).
type KeyMinter struct {
	http    *http.Client
	tailnet string
}

func NewKeyMinter(clientID, clientSecret, tailnet string) *KeyMinter {
	cc := &clientcredentials.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		TokenURL:     "https://api.tailscale.com/api/v2/oauth/token",
	}
	return &KeyMinter{http: cc.Client(context.Background()), tailnet: tailnet}
}

// Mint returns a single-use, ephemeral, pre-authorized key bound to tags.
//
// Single-use and short-lived on purpose: the key is consumed by the node coming up
// moments later, so a leaked one is worthless almost immediately, and nothing long-lived
// has to be stored or revoked.
func (m *KeyMinter) Mint(ctx context.Context, tags []string) (string, error) {
	body, err := json.Marshal(map[string]any{
		"description":   fmt.Sprintf("tsoidc %v", tags),
		"expirySeconds": 300,
		"capabilities": map[string]any{
			"devices": map[string]any{
				"create": map[string]any{
					"reusable":      false,
					"ephemeral":     true,
					"preauthorized": true,
					"tags":          tags,
				},
			},
		},
	})
	if err != nil {
		return "", err
	}

	url := fmt.Sprintf("https://api.tailscale.com/api/v2/tailnet/%s/keys", m.tailnet)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := m.http.Do(req.WithContext(ctx))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		// The message matters here: "tag not allowed" and "insufficient scope" are the two
		// failures every first deployment hits, and both are in the API's response text.
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", fmt.Errorf("tailscale API %s: %s", resp.Status, bytes.TrimSpace(msg))
	}

	var out struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.Key == "" {
		return "", fmt.Errorf("tailscale API returned no key")
	}
	return out.Key, nil
}
