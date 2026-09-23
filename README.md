# tsoidc

**An OIDC bearer token in, a tailnet identity out.**

tsoidc is a small reverse proxy that lets callers who are *not* on your tailnet reach a
service that is, without handing out node keys or a shared API key. A caller presents an
OIDC token; tsoidc verifies it, maps its claims to a set of Tailscale **tags**, and
forwards the request from a `tsnet` node wearing exactly those tags. The upstream sees an
ordinary tailnet peer whose identity your ACL can address — and never sees the token.

```text
   OIDC caller                    tsoidc                        tailnet
   ───────────                    ──────                        ───────
   Authorization:      ┌──────────────────────────┐
   Bearer <jwt>  ────► │ 1. verify (JWKS, iss+aud)│
                       │ 2. claims → tags         │
                       │    groups=[eng]          │
                       │      → tag:tsoidc-eng    │
                       │ 3. pick the node         │        ┌──► node tag:tsoidc-eng ─┐
                       │    wearing those tags    │────────┤                          ├──► upstream
                       └──────────────────────────┘        └──► node tag:tsoidc-ci ──┘     WhoIs(peer)
                                                                                           → "tag:tsoidc-eng"
```

## Why it works this way

A Tailscale identity belongs to a **node**, not to a request. There is no header to set
and nothing to sign: a peer asks the control plane who the other end of the connection is,
and gets back a login name and tags. So the only lever a bridge has is *which node a
request egresses from*, and mapping N callers onto M identities means running M nodes.

`tsnet` makes that cheap — a node is a struct literal, not a container — so tsoidc keeps a
small pool of them, one per tag set, created on first use and closed when idle.

The mapping is **one-way by construction**: a machine-minted auth key must be tagged, so
claims can become a *tag* identity but never a *user* identity. tsoidc does not pretend
otherwise. If you need the upstream to see `alice@example.com`, Alice has to log a node in
herself — that is a different program.

## Quick start

1. **Create a Tailscale OAuth client** with the `auth_keys` scope and the tags you intend
   to use.
2. **Own and grant those tags** in the tailnet policy file:

   ```jsonc
   "tagOwners": {
     "tag:tsoidc-eng": ["tag:tsoidc"],
     "tag:tsoidc-ci":  ["tag:tsoidc"],
   },
   "grants": [
     { "src": ["tag:tsoidc-eng"], "dst": ["tag:my-upstream"], "ip": ["*"] },
   ]
   ```

3. **Write the config** (see `tsoidc.example.yaml`) and run it:

   ```sh
   TS_OAUTH_CLIENT_ID=... TS_OAUTH_CLIENT_SECRET=... tsoidc -config tsoidc.yaml
   ```

4. Point a client at it:

   ```sh
   curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/things
   ```

## Mapping

```yaml
rules:
  - name: engineering
    claims: { groups: [engineering] }
    tags: [tag:tsoidc-eng]

  - name: ci
    claims:
      iss: [https://token.actions.githubusercontent.com]
      sub: ["repo:acme/*"]
    tags: [tag:tsoidc-ci]
```

- Claims within a rule are **ANDed**; the values of one claim are **ORed**.
- Scalar claims (`sub`) and list claims (`groups`) both work.
- `*` is allowed only as a **trailing** wildcard. This picks which identity a caller
  borrows; a `*` in the middle is a class of surprise a security decision shouldn't carry.
- **First match wins. No match is a deny** — there is no default identity, because the
  absence of a mapping is the absence of an identity.
- Tags are a **closed set, written in the file**. Templating them from a claim
  (`tag:user-{{.email}}`) looks attractive and is a trap: the tailnet policy has to own a
  tag before it can be applied, so a templated tag turns a config error into a runtime
  failure, and turns a claim the issuer controls into a request for privileges. Every
  identity this bridge can borrow is visible in one file, next to the policy that grants it.

## What it deliberately doesn't do

| | |
|---|---|
| Per-**user** tailnet identity | Impossible without the user logging a node in. Machine-minted keys must be tagged. |
| Authorization | It maps identity; it does not decide what you may do. That's the upstream's ACL and the tailnet grants. |
| Templated / dynamic tags | See above. |
| Multi-upstream routing | One upstream per instance. Run two. |
| Token exchange, refresh, storage | Nothing is stored. Auth keys are single-use and expire in 5 minutes. |

## Operational notes

- **Cold start.** The first request for a tag set waits for the node to join (a second or
  two). Subsequent ones don't. `/healthz` reports how many nodes are up.
- **Ephemeral nodes.** Nodes deregister themselves when closed, so idle identities leave
  nothing behind in the admin console. `stateDir` is disposable.
- **Streaming.** `FlushInterval: -1` — SSE and other long-lived streams pass straight
  through, which is most of what this tends to carry.
- **One transport per node.** The dialer *is* the identity, so connections are never
  pooled across identities.
- **Failure mode you will hit first:** `502 tailnet node unavailable`, with the Tailscale
  API's own message in the log — almost always a tag with no `tagOwners` entry, or an
  OAuth client not allowed to apply it.
- **Trust concentration.** tsoidc holds credentials that can mint nodes for every tag it
  is allowed to apply. Give its OAuth client the narrowest tag set that works, and treat
  the process the way you'd treat any other identity broker.

## Build

```sh
go test ./...
go build -o tsoidc .
```

~900 lines of Go, four direct dependencies: `tailscale.com`, `github.com/coreos/go-oidc/v3`,
`golang.org/x/oauth2`, `gopkg.in/yaml.v3`.

## Design

The reasoning behind the shape of this is in [ARCHITECTURE.md](ARCHITECTURE.md); what is
planned next is in [ROADMAP.md](ROADMAP.md).
