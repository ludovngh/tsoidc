# 🐳 Deployment

Running tsoidc for real: the container image, a browser login in front, and what to check when something fails.

## Docker

Images for `linux/amd64` and `linux/arm64` are published to `ghcr.io/ludovngh/tsoidc` for
every release tag (`v1.2.3`, also tagged `1.2.3` and `1.2`). Pin the digest the release
lists rather than a tag:

```sh
docker run -e TS_AUTHKEY -p 8080:8080 ghcr.io/ludovngh/tsoidc@sha256:... \
  --upstream http://grafana.your-tailnet.ts.net \
  --issuer https://idp.example.com --audience tsoidc \
  --allow groups=eng --tag tag:eng
```

The image listens on `:8080` and keeps state in `/var/lib/tsoidc`. Each image is signed
by the release workflow itself, with no long-lived key. Check that an image came from
this repository's release workflow before running it:

```sh
cosign verify ghcr.io/ludovngh/tsoidc@sha256:... \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/ludovngh/tsoidc/.github/workflows/release.yml@refs/tags/v'
```

Releases up to v0.2.0 were signed before the repository moved from `ludov04`, so verify
those with `ludov04` in place of `ludovngh` in the identity.

To build your own: `docker build --build-arg VERSION=dev -t tsoidc .`

`tsoidc --version` prints the version, which `/.tsoidc/healthz` also reports. Block that path at whatever terminates TLS in front of a public tsoidc: see [the health check](configuration.md#reference).

## Behind a browser login

tsoidc verifies tokens; it does not log users in. To put a browser in front, run
[oauth2-proxy] ahead of it and have it forward the ID token:

```sh
oauth2-proxy --upstream=http://tsoidc:8080 --pass-authorization-header=true ...
```

Use oauth2-proxy's client ID as tsoidc's `--audience`, and set `--cookie-refresh` below
the ID token's lifetime so a live session never carries an expired token. Remember that
once a tailnet service has a public front door, the OIDC session — not the tailnet ACL —
is the perimeter.

[oauth2-proxy]: https://oauth2-proxy.github.io/oauth2-proxy/

## Troubleshooting

| Symptom | Cause |
|---|---|
| `502 tailnet node unavailable` | The node could not join. The log has Tailscale's own message — almost always a tag with no `tagOwners` entry, or an OAuth client not allowed to apply it. |
| `401 invalid token` | Wrong issuer, audience, signature, or expired. The log says which. |
| `403 no tailnet identity is mapped` | The token is valid but matches no rule. The log has its `sub` and `iss`. |
| `404` on every path | With `endpoints`, the request's `Host` matches no endpoint's `host`. |
| Startup fails with "signs for all of its users" | A rule could match a shared issuer's tokens without pinning your organization. Add the claim the message names with an exact value, or limit the rule with `iss`. See [Shared issuers](shared-issuers.md). |
