# tsoidc

**An OIDC bearer token in, a tailnet identity out.**

tsoidc lets callers that are *not* on your tailnet — CI jobs, service accounts, users
behind a browser login — reach a service that is, without handing out node keys or a
shared API key. It verifies the caller's OIDC token, maps its claims to Tailscale
**tags**, and forwards the request from a tailnet node wearing exactly those tags. The
upstream sees an ordinary tailnet peer your ACL can address, and never sees the token.

```text
 caller ──Bearer <jwt>──► tsoidc ── verify ── claims → tags ── node tag:ci ──► upstream
                                                                               WhoIs → tag:ci
```

## Quick start

**1. Give tsoidc a way to join the tailnet.** Create an [OAuth client] with the
`auth_keys` scope, allowed to apply the tags you will use, and make sure the policy file
owns and grants those tags:

```jsonc
"tagOwners": { "tag:ci": ["autogroup:admin"] },
"grants":    [{ "src": ["tag:ci"], "dst": ["tag:grafana"], "ip": ["*"] }],
```

**2. Run it.**

```sh
go install github.com/ludov04/tsoidc@latest

export TS_AUTHKEY=tskey-client-...     # the OAuth client secret
tsoidc --upstream http://grafana.your-tailnet.ts.net \
       --issuer   https://token.actions.githubusercontent.com \
       --audience tsoidc \
       --allow    repository_owner=acme \
       --tag      tag:ci
```

**3. Call it.**

```sh
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/health
```

The first request for a tag set waits a second or two while its node joins; later ones
don't. That's it — there is no config file unless you want one.

[OAuth client]: https://tailscale.com/kb/1215/oauth-clients

## Rules

A rule says *which tokens* borrow *which tags*. On the command line you get one rule:

```sh
--allow groups=eng --allow groups=ops --allow email_verified=true --tag tag:eng
```

- Different claims are **ANDed**; values of the same claim are **ORed**. The rule above
  is `(groups ∋ eng OR groups ∋ ops) AND email_verified = true`.
- Scalar claims (`sub`) and list claims (`groups`) both work.
- `*` is allowed only at the **end** of a value, as a prefix match: `ref=refs/tags/*`.
- A token that matches no rule gets **403**. There is no default identity.
- Some issuers sign tokens for everyone on their platform: GitHub Actions, GitLab.com,
  Google, Buildkite, Terraform Cloud and Anthropic. A rule that could match their tokens
  must pin the claim naming *you* to exact values — `repository_owner` or
  `repository_owner_id` for GitHub, `namespace_path` or `project_path` for GitLab,
  `email` or `hd` for Google, `tenant` for Anthropic — or tsoidc refuses to start. Prefer
  the numeric `_id` claims: names can be re-registered by someone else. The audience is
  not a substitute: a platform that lets any of its customers name your address as their
  gateway will issue them a token with your `aud`.

For several rules or issuers, use a file — same keys as the flags, and flags override it.
See [`tsoidc.example.yaml`](tsoidc.example.yaml):

```yaml
upstream: http://internal-api.your-tailnet.ts.net
issuers:
  - issuer: https://idp.example.com
    audiences: [tsoidc]
rules:                                # first match wins
  - name: engineering
    claims: { groups: [engineering] }
    tags: [tag:tsoidc-eng]
  - name: ci
    claims: { repository_owner_id: ["1234567"] }
    tags: [tag:tsoidc-ci]
```

```sh
tsoidc --config tsoidc.yaml
```

Tags are always written out, never templated from a claim (`tag:user-{{.email}}`): the
tailnet policy has to own a tag before it can be applied, and a claim the issuer controls
should not get to ask for privileges. Every identity tsoidc can borrow is visible in one
place.

## Several upstreams

One process can front several services, each on its own hostname. Replace `upstream`,
`issuers` and `rules` with a list of `endpoints`:

```yaml
endpoints:
  - host: grafana.example.com
    upstream: http://grafana.your-tailnet.ts.net
    issuers:
      - issuer: https://token.actions.githubusercontent.com
        audiences: [https://grafana.example.com]
    rules:
      - name: ci
        claims: { repository_owner_id: ["1234567"] }
        tags: [tag:tsoidc-ci]
  - host: api.example.com
    upstream: http://internal-api.your-tailnet.ts.net
    # issuers and rules for this endpoint
```

A request goes to the endpoint whose `host` matches its `Host` header; any other host
gets **404**. Each endpoint has its own issuers, so use the endpoint's own URL as the
audience: a token minted for one endpoint is then useless at another. Endpoints whose
rules map to the same tags share one tailnet node.

## Credentials

`TS_AUTHKEY` (or `TS_CLIENT_SECRET`) is read from the environment only — never from a
flag or the file. It is either:

- **an OAuth client secret** (`tskey-client-…`, recommended). tsnet mints a single-use,
  ephemeral, pre-authorized key per node with that node's tags. Serves any number of tag
  sets.
- **a tagged auth key.** Every node wears the key's tags, so it serves exactly one tag set.
  Make it **reusable** and **ephemeral**: idle nodes are closed and rejoin on demand.

## Reference

| Flag | Default | |
|---|---|---|
| `--upstream` | | URL of the service on the tailnet. Path is preserved. |
| `--issuer`, `--audience` | | Accepted OIDC issuer. An audience is required. |
| `--allow`, `--tag` | | One rule, as above. |
| `--config` | | YAML file for several issuers or rules. |
| `--listen` | `localhost:8080` | Use `:8080` to accept remote callers. |
| `--pass-authorization` | off | Also forward the caller's token upstream. |
| `--state-dir` | user cache dir | tsnet state. Disposable — nodes are ephemeral. |
| `--idle-timeout` | `15m` | Close a node unused for this long. |
| `--hostname-prefix` | `tsoidc` | Nodes are named `<prefix>-<tags>-<hash>`. |
| `--log-json` | off | Structured logs for production. |
| `--check` | | Validate the config, print its hash, and exit. Needs no `TS_AUTHKEY`. |

`GET /.tsoidc/healthz` reports liveness, the number of nodes up, and `config`: a short
hash of the endpoints in force. Every other path is proxied.

### Reloading

`kill -HUP <pid>` re-reads the flags and config file and swaps in the new endpoints and
rules without dropping requests in flight. If the new config is invalid, or changes
something only a restart can (`listen`, `stateDir`, `hostnamePrefix`, `idleTimeout`, the
Tailscale credential), the old config stays in force and the error is logged; the
`config` hash in the health check tells you whether a reload took. To catch mistakes
before sending the signal, run `tsoidc --config tsoidc.yaml --check` first, in CI or
on the host: it prints the same hash the health check will report once the reload takes. Nodes for tags no
rule uses any more close once idle.

### Request log

Every request logs one `request` line, with `--log-json` a JSON object:

| Field | |
|---|---|
| `host`, `method`, `path` | what was asked for |
| `outcome` | `proxied`, `no_token`, `invalid_token`, `no_rule` or `node_unavailable` |
| `status` | what the caller got, the upstream's status when proxied |
| `ms` | time to the end of the response |
| `sub`, `iss` | from a verified token only |
| `rule`, `tags` | the rule that matched and the identity used |
| `err` | why a token was rejected or a node could not join — never sent to the caller |

## Docker

Images for `linux/amd64` and `linux/arm64` are published to `ghcr.io/ludov04/tsoidc` for
every release tag (`v1.2.3`, also tagged `1.2.3` and `1.2`). Pin the digest the release
lists rather than a tag:

```sh
docker run -e TS_AUTHKEY -p 8080:8080 ghcr.io/ludov04/tsoidc@sha256:... \
  --upstream http://grafana.your-tailnet.ts.net \
  --issuer https://idp.example.com --audience tsoidc \
  --allow groups=eng --tag tag:eng
```

The image listens on `:8080` and keeps state in `/var/lib/tsoidc`. Each image is signed
by the release workflow itself, with no long-lived key. Check that an image came from
this repository's release workflow before running it:

```sh
cosign verify ghcr.io/ludov04/tsoidc@sha256:... \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/ludov04/tsoidc/.github/workflows/release.yml@refs/tags/v'
```

To build your own: `docker build --build-arg VERSION=dev -t tsoidc .`

`tsoidc --version` prints the version, which `/.tsoidc/healthz` also reports.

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

## Web agents and MCP

An MCP server on your tailnet is an upstream like any other, so an MCP **client** that
already holds a token reaches it through tsoidc with nothing extra — one running in CI, on
a platform that mints OIDC tokens for its workloads, or behind your own IdP.

A **web agent** — claude.ai, ChatGPT connectors and the like — arrives with no token, and
obtains one by following the [MCP authorization specification][mcp-auth]: the server
answers an unauthenticated request with `WWW-Authenticate: Bearer
resource_metadata="…/.well-known/oauth-protected-resource"`, the client reads that
document to find an authorization server, registers itself there, and runs an OAuth 2.1
authorization-code flow for a token scoped to the server it is calling. tsoidc is not the
other side of that flow. It verifies tokens and does not mint them: no authorization or
token endpoint, no client registration, no protected-resource metadata, and its challenge
to a caller with no token is `Bearer realm="tsoidc"`, which names no document to follow.

**So you cannot put a web agent in front of your own MCP server with tsoidc alone.** That
is a limit, not a missing flag. Closing it takes an authorization server *ahead* of
tsoidc — one that handles the agent's discovery, registration and consent, mints its own
tokens, and appears to tsoidc as one more entry in `issuers:`, pinned by a rule like any
other. Run your own and tsoidc needs no changes. tsoidc itself will not grow one: by the
owner decision recorded in [CLAUDE.md](CLAUDE.md) under *Open source first*, the OAuth
2.1 front door belongs to the hosted product, where it is still being built and is not
available yet.

[mcp-auth]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization

## Troubleshooting

| Symptom | Cause |
|---|---|
| `502 tailnet node unavailable` | The node could not join. The log has Tailscale's own message — almost always a tag with no `tagOwners` entry, or an OAuth client not allowed to apply it. |
| `401 invalid token` | Wrong issuer, audience, signature, or expired. The log says which. |
| `403 no tailnet identity is mapped` | The token is valid but matches no rule. The log has its `sub` and `iss`. |
| `404` on every path | With `endpoints`, the request's `Host` matches no endpoint's `host`. |
| Startup fails with "signs for all of its users" | A rule could match a shared issuer's tokens without pinning your organization. Add the claim the message names, or limit the rule with `iss`. |

## What it doesn't do

- **Per-user tailnet identity.** A machine-minted key must be tagged, so claims can become
  a *tag*, never a *user*. If the upstream needs to see `alice@example.com`, that user
  has to log a node in themselves.
- **Authorization.** tsoidc picks an identity; the tailnet grants and the upstream decide
  what it may do.
- **Mint tokens.** It is not an OAuth 2.1 authorization server, so a caller that does not
  already have a token cannot get one from it — see [Web agents and
  MCP](#web-agents-and-mcp).

Why it is shaped this way, and the security model: [ARCHITECTURE.md](ARCHITECTURE.md).

## Development

```sh
go test -race ./...
go build .
```

One test needs a real tailnet and is skipped without it: set `TS_TEST_AUTHKEY` to an
OAuth client secret that may apply `TS_TEST_TAG`, owned in the policy and allowed to
reach itself on port 80. It checks that a request proxied through a node arrives from a
peer the tailnet says wears that tag.

Pull requests get an automated review from Claude; ask follow-ups with `@claude` in a
comment. The invariants it checks — and that any change must keep — are in
[CLAUDE.md](CLAUDE.md).

MIT licensed.
