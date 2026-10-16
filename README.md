# tsoidc 🔐

**An OIDC token in, a tailnet identity out.**

Let your CI jobs, service accounts and AI agents reach services on your
[Tailscale](https://tailscale.com) network, with no node keys to hand out and no shared
API keys.

```text
 caller ──Bearer <jwt>──► tsoidc ──► node wearing tag:ci ──► your service
```

tsoidc checks the caller's OIDC token, picks the Tailscale **tags** your rules map it to,
and forwards the request from a tailnet node wearing exactly those tags. Your service sees
an ordinary tailnet peer that your ACLs already know how to handle. It never sees the token.

## ✨ Why tsoidc

- 🔑 **No secrets to share.** Callers use the OIDC tokens their platform already gives
  them: GitHub Actions, GitLab, Google, your own IdP.
- 🏷️ **Your ACLs stay in charge.** Every caller becomes a tagged tailnet peer, so the
  policy file you already have decides what it can reach.
- 🚪 **Closed by default.** No matching rule means no access. A risky config refuses to
  start rather than quietly letting the wrong caller in.
- ⚡ **One binary, a few flags.** No database and no config file until you want one.

## 🚀 Getting started

**1. Let tsoidc join your tailnet.** Create a Tailscale [OAuth client] with the
`auth_keys` scope that may apply your tag, and grant that tag access in your policy file:

```jsonc
"tagOwners": { "tag:ci": ["autogroup:admin"] },
"grants":    [{ "src": ["tag:ci"], "dst": ["tag:grafana"], "ip": ["*"] }],
```

**2. Run it.** This example lets GitHub Actions jobs from your organization reach
Grafana:

```sh
go install github.com/ludovngh/tsoidc/cmd/tsoidc@latest

export TS_AUTHKEY=tskey-client-...     # your OAuth client secret
tsoidc --upstream http://grafana.your-tailnet.ts.net \
       --issuer   https://token.actions.githubusercontent.com \
       --audience tsoidc \
       --allow    repository_owner_id=1234567 \
       --tag      tag:ci
```

Replace `1234567` with your GitHub organization's numeric id.

**3. Call it.**

```sh
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/health
```

🎉 That's it. The first request for a tag takes a second or two while its node joins;
later requests go straight through.

Prefer containers? 🐳 `ghcr.io/ludovngh/tsoidc` takes the same flags. See
[Deployment](docs/deployment.md).

[OAuth client]: https://tailscale.com/kb/1215/oauth-clients

## 📚 Learn more

| | |
|---|---|
| ⚙️ [Configuration](docs/configuration.md) | Rules, config files, several upstreams, flags, reloading, logs |
| 🛡️ [Shared issuers](docs/shared-issuers.md) | Safely accepting tokens from GitHub, GitLab, Google, Vercel and other shared platforms |
| 🤖 [AI agents and MCP](docs/agents.md) | MCP servers, Keycloak for web agents, Claude agents |
| 🐳 [Deployment](docs/deployment.md) | Docker, image signatures, browser login, troubleshooting |
| 🧠 [Architecture](docs/ARCHITECTURE.md) | Why it works this way, and the security model |

## 🙅 What it doesn't do

- **Per-user identities.** Claims become a *tag*, never a tailnet *user*.
- **Authorization.** tsoidc picks an identity. Your ACLs and your service decide what
  that identity may do.
- **Issue tokens.** Callers bring their own. For web agents that need a login flow, see
  [AI agents and MCP](docs/agents.md).

## 🤝 Contributing

Issues and pull requests are welcome!

```sh
go test -race ./...
go build ./cmd/tsoidc
```

Every PR gets an automated review against the security invariants in
[CLAUDE.md](CLAUDE.md). Ask it follow-ups with `@claude` in a comment.

📄 MIT licensed.
