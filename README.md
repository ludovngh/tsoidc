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
- `*` is allowed only at the **end** of a value, as a prefix match: `sub=repo:acme/*`.
- A token that matches no rule gets **403**. There is no default identity.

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
    claims: { sub: ["repo:acme/*"] }
    tags: [tag:tsoidc-ci]
```

```sh
tsoidc --config tsoidc.yaml
```

Tags are always written out, never templated from a claim (`tag:user-{{.email}}`): the
tailnet policy has to own a tag before it can be applied, and a claim the issuer controls
should not get to ask for privileges. Every identity tsoidc can borrow is visible in one
place.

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

`GET /.tsoidc/healthz` reports liveness and the number of nodes up. Every other path is
proxied.

## Docker

```sh
docker build -t tsoidc .
docker run -e TS_AUTHKEY -p 8080:8080 tsoidc \
  --upstream http://grafana.your-tailnet.ts.net \
  --issuer https://idp.example.com --audience tsoidc \
  --allow groups=eng --tag tag:eng
```

The image listens on `:8080` and keeps state in `/var/lib/tsoidc`.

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

## What it doesn't do

- **Per-user tailnet identity.** A machine-minted key must be tagged, so claims can become
  a *tag*, never a *user*. If the upstream needs to see `alice@example.com`, that user
  has to log a node in themselves.
- **Authorization.** tsoidc picks an identity; the tailnet grants and the upstream decide
  what it may do.
- **More than one upstream.** Run one instance per upstream.

Why it is shaped this way, and the security model: [ARCHITECTURE.md](ARCHITECTURE.md).

## Development

```sh
go test -race ./...
go build .
```

Pull requests get an automated review from Claude; ask follow-ups with `@claude` in a
comment. The invariants it checks — and that any change must keep — are in
[CLAUDE.md](CLAUDE.md).

MIT licensed.
