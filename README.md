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
go install github.com/ludov04/tsoidc/cmd/tsoidc@latest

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
- Some issuers sign tokens for everyone on their platform. A rule that could match one
  of those must pin the claim naming *you*, or tsoidc refuses to start — see
  [Shared issuers](#shared-issuers).

For several rules or issuers, use a file — same keys as the flags, and flags override it.
See [`examples/tsoidc.example.yaml`](examples/tsoidc.example.yaml):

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

### Nested claims

Some issuers put their claims inside an object. Keycloak nests roles per client, Okta and
Auth0 namespace custom claims, and AWS STS puts everything AWS-specific under one key
named `https://sts.amazonaws.com/`. `claims` only addresses the top level; `claimPaths`
addresses a path through the object:

```yaml
rules:
  - name: reporting
    claims:
      iss: [https://idp.example.com]
    claimPaths:
      - path: [resource_access, reporting, roles]   # a LIST of keys, not "a.b.c"
        values: [tsoidc-reader]
    tags: [tag:tsoidc-data]
```

- `path` is a list of literal object keys. There is no dotted or slash-separated form on
  purpose: real claim names contain both (`https://example.com/roles`), so `a.b` could
  mean the flat claim `a.b` or the nested `a` → `b`, and picking the wrong one picks a
  different rule and a different tag set.
- `claimPaths` entries are **ANDed** with each other and with `claims`, and their `values`
  are **ORed**, exactly like a `claims` entry. The leaf may be a scalar or a list.
- A path that does not resolve is a **deny**, and so is one that resolves to an object, a
  number, a bool or a null. Only a string (or a list of them) can match, so adding a
  nested constraint can only narrow a rule.
- Every segment must be an object key. There are no array indices, and `*` is not allowed
  in a segment — a wildcard segment would address every member of an object at once.
- `iss` and the shared-issuer pins above are read at the top level only. A nested path
  ending in `repository` is not a pin for GitHub, and tsoidc still refuses to start.

**Only constrain a nested member the issuer sets.** Under AWS's
`https://sts.amazonaws.com/`, `aws_account`, `org_id`, `lambda_source_function_arn` and
`principal_tags` come from AWS and IAM, but `request_tags` are chosen by the *caller* in
the `AssumeRoleWithWebIdentity` or `TagSession` call. A rule keyed on `request_tags` lets
any caller that can already reach the endpoint pick which of your rules it matches, and so
which tailnet identity it borrows. tsoidc cannot tell the two apart — you have to.

Tags are always written out, never templated from a claim (`tag:user-{{.email}}`): the
tailnet policy has to own a tag before it can be applied, and a claim the issuer controls
should not get to ask for privileges. Every identity tsoidc can borrow is visible in one
place.

## Shared issuers

One issuer per platform signs for every customer of that platform, so a valid signature,
issuer, audience and expiry still leave "whose token is this?" open. Only a claim naming
your organization answers it. tsoidc knows these issuers and will not start if a rule
could match one of them without pinning one of its claims:

| Platform | Issuer | Pin one of |
|---|---|---|
| GitHub Actions | `https://token.actions.githubusercontent.com` | `repository_owner_id`, `repository_owner`, `repository_id`, `repository` |
| GitLab.com | `https://gitlab.com` | `namespace_id`, `namespace_path`, `project_id`, `project_path` |
| Google | `https://accounts.google.com` | `sub`, `email`, `hd` |
| Buildkite | `https://agent.buildkite.com` | `organization_slug` |
| Terraform Cloud | `https://app.terraform.io` | `terraform_organization_id`, `terraform_organization_name` |
| Claude Tag federated agent access | `https://identity.anthropic.com/agents` | `tenant`, `sub` |
| Cursor cloud agents | `https://api.cursor.com` | `team_id` |
| Devin | `https://app.devin.ai` | `org_id` |
| Deno Deploy | `https://oidc.deno.com` | `org_id` |
| Modal | `https://oidc.modal.com` | `workspace_id` |
| E2B | `https://id.e2b.dev` | `project_id` |
| Vercel (global issuer mode) | `https://oidc.vercel.com` | `owner_id` |
| Vercel (team issuer mode) | `https://oidc.vercel.com/<team slug>` | `owner_id` |
| Fly.io | `https://oidc.fly.io/<org slug>` | `org_id` |
| GitHub Enterprise Cloud | `https://token.actions.githubusercontent.com/<enterprise slug>` | `repository_owner_id`, `repository_owner`, `repository_id`, `repository` |

- The pin must be **exact values**. A trailing `*` is a prefix, and the prefix one
  segment shorter is the whole platform, so a prefix never counts as a pin. Pin
  `tenant: [org_…]` rather than a `sub` prefix for Claude Tag, for example.
- For Claude Tag, `tenant` is the durable pin; an exact `sub` names one agent and is
  narrower, but it breaks (closed, with a 403) when a Slack channel is deleted and
  recreated, because that mints a new agent id.
- Prefer the `_id` claims. A rename releases a slug, and whoever registers it next
  inherits every rule that named it: their token carries your slug and borrows your tags.
  For Deno and Vercel, where nobody is relying on the slug yet, only the id counts as a
  pin at all.
- The audience is not a substitute: a platform that lets any of its customers name your
  address as their gateway will issue them a token with your `aud`.
- A claim that is only sometimes present still works as a pin, because a rule requires
  every claim it lists: a Cursor token with no `team_id` matches no rule and gets 403.
- Vercel's team issuer mode, Fly.io and GitHub Enterprise Cloud's enterprise issuer
  name you in the issuer, but by slug. Whoever registers your slug after a rename or
  deletion gets your exact issuer and default `aud`, so tsoidc checks every issuer under
  those prefixes like a shared one.
- An issuer that names you by something that cannot be reissued — a Devin enterprise
  domain, an Entra tenant id — is not shared, so tsoidc does not check it.
- A rule for a different issuer is unaffected as long as it says so with
  `iss: [https://your-idp.example.com]`.

The list is the issuers tsoidc ships knowing about, not the issuers it accepts. Any other
OIDC issuer works; you just get no startup check, so pin your organization's claim
yourself. [Open an issue](https://github.com/ludov04/tsoidc/issues) for a platform that
should be on the list.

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

An endpoint can also have its own `listen` address. It is then served on that address
only, and the other endpoints are not served there, so a firewall in front of each port
decides who can reach which endpoint, whatever `Host` a caller sends:

```yaml
listen: :8080              # endpoints without their own listen, and the health check
endpoints:
  - host: api.example.com
    # ...
  - host: mcp.example.com
    listen: :8081          # only this endpoint, and nothing else, answers here
    # ...
```

`/.tsoidc/healthz` answers on every address.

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
hash of the endpoints in force. Every other path is proxied. It takes no credential, which
is fine on `localhost` — so when tsoidc is reachable from the internet, block that one path
at whatever terminates TLS in front of it. The version and the config hash are for you.

### Reloading

`kill -HUP <pid>` re-reads the flags and config file and swaps in the new endpoints and
rules without dropping requests in flight. If the new config is invalid, or changes
something only a restart can (the set of `listen` addresses, `stateDir`, `hostnamePrefix`, `idleTimeout`, the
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
other. Run your own and tsoidc needs no changes. tsoidc itself will not grow one: the
OAuth 2.1 front door belongs to a separate hosted product, which is not available yet
(see *Open source first* in [CLAUDE.md](CLAUDE.md)).

### A free one: Keycloak

[Keycloak] registers clients dynamically and issues JWT access tokens, so it is the
authorization server and tsoidc stays as it is. You need two public HTTPS names:
`idp.example.com` for Keycloak, and `mcp.example.com`, where a proxy serves the
protected-resource document and passes everything else to tsoidc.

**1. Keycloak.** Run it on port 8180, behind the proxy, which speaks plain HTTP to it:

```sh
docker run -d --name keycloak -p 127.0.0.1:8180:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$ADMIN_PASSWORD" \
  -e KC_HOSTNAME=https://idp.example.com -e KC_PROXY_HEADERS=xforwarded -e KC_HTTP_ENABLED=true \
  quay.io/keycloak/keycloak:26.4.7 start
```

Then create a realm and a user. Add a client scope that puts `tsoidc` in every access
token's `aud`. Then allow self-registration only for redirect URIs on hosts you name:

```sh
kc() { docker exec keycloak /opt/keycloak/bin/kcadm.sh "$@"; }
kc config credentials --server http://localhost:8080 --realm master --user admin --password "$ADMIN_PASSWORD"
kc create realms -s realm=mcp -s enabled=true
kc create users -r mcp -s username=alice -s enabled=true -s email=alice@example.com -s emailVerified=true
kc set-password -r mcp --username alice --new-password "$ALICE_PASSWORD"
SCOPE=$(kc create client-scopes -r mcp -s name=tsoidc -s protocol=openid-connect -i)
kc create "client-scopes/$SCOPE/protocol-mappers/models" -r mcp -s name=audience \
  -s protocol=openid-connect -s protocolMapper=oidc-audience-mapper \
  -s 'config."included.custom.audience"=tsoidc' -s 'config."access.token.claim"=true'
kc update "realms/mcp/default-default-client-scopes/$SCOPE" -r mcp
TH=$(kc get components -r mcp \
  -q type=org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy --fields id,name | jq -r '.[] | select(.name=="Trusted Hosts").id')
kc update "components/$TH" -r mcp -s 'config."trusted-hosts"=["localhost","claude.ai"]' \
  -s 'config."host-sending-registration-request-must-match"=["false"]' \
  -s 'config."client-uris-must-match"=["true"]'
APMT=$(kc get components -r mcp \
  -q type=org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy --fields id,name,subType \
  | jq -r '.[] | select(.name=="Allowed Protocol Mapper Types" and .subType=="anonymous").id')
kc update "components/$APMT" -r mcp -s 'config."allowed-protocol-mapper-types"=["oidc-sha256-pairwise-sub-mapper","oidc-address-mapper","oidc-full-name-mapper","saml-user-property-mapper","saml-role-list-mapper","saml-user-attribute-mapper"]'
```

`localhost` is for Claude Code's redirect and `claude.ai` for its connectors. The first
time a newly registered client signs a user in, Keycloak asks that user to consent.

The last command matters as much as the rule in step 3. By default a client that registers
itself may bring its own claim mappers, and two of them copy a profile field the user can
edit — their first name, say — into any claim, `sub` and `preferred_username` included.
Left on, any user can sign in as any other. Removing those two mapper types closes it.

**2. The proxy.** It answers the one document tsoidc does not serve, and keeps Keycloak's
admin console off the public name — whoever reaches it can create a user. With [Caddy]:

```caddyfile
idp.example.com {
	@admin path /admin* /realms/master*
	respond @admin 404
	reverse_proxy localhost:8180
}
mcp.example.com {
	handle /.well-known/oauth-protected-resource* {
		header Content-Type application/json
		respond `{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://idp.example.com/realms/mcp"]}`
	}
	reverse_proxy localhost:8080
}
```

**3. tsoidc.** Pin the *user*, never the client: anyone can register a client, so `azp`
and `aud` say nothing about who is calling. Pin a claim the user cannot change —
`preferred_username`, `sub`, or `groups` from group membership you assign — and never
`email` or `name`, which users edit themselves in Keycloak's account console. (With
*Email as username* on, `preferred_username` is the email too, so pin `sub` instead.) Every
account that can sign in to the realm is then trusted as far as its claims match, so keep
it to accounts you create and leave *User registration* off. The MCP server is an ordinary
tailnet node, and your ACL must let `tag:mcp` reach its port.

```sh
tsoidc --upstream http://mcp.your-tailnet.ts.net:3001 \
       --issuer   https://idp.example.com/realms/mcp \
       --audience tsoidc \
       --allow    preferred_username=alice \
       --tag      tag:mcp
```

**4. Connect.** `claude mcp add --transport http tailnet-mcp https://mcp.example.com/mcp`,
then run `/mcp` → *Authenticate*. Claude Code finds Keycloak through the document,
registers itself, and opens a browser for alice to sign in. Any other Keycloak user gets a
403 from tsoidc, which Claude Code reports as credentials *rejected on reconnect*.

Run end to end, to an MCP server on a tagged tailnet node, on 10 October 2026 with Claude
Code 2.1.291, Keycloak 26.4.7 and Caddy 2. claude.ai
connectors follow the same specification, but we have not run them against this setup.

**Why not `tsidp`?** Tailscale's [tsidp] supports dynamic registration, but its access
tokens are random strings rather than JWTs, so tsoidc has nothing to verify. It also
refuses registration over Funnel, so a web agent outside the tailnet cannot register with it.

[Keycloak]: https://www.keycloak.org
[Caddy]: https://caddyserver.com
[tsidp]: https://github.com/tailscale/tsidp

[mcp-auth]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization

## Claude agents

Anthropic's Claude Tag has *federated agent access*: an agent working in a Slack channel
calls your service with a short-lived OIDC token instead of a stored credential. Register
tsoidc's public address as a **gateway** in Claude's admin settings, then verify its tokens
like any other caller's:

```yaml
upstream: http://grafana.your-tailnet.ts.net

issuers:
  - issuer: https://identity.anthropic.com/agents   # no trailing slash
    audiences: ["https://gateway.example.com"]      # the registered address, scheme included

rules:
  - name: claude-ops-channel
    claims:
      iss: ["https://identity.anthropic.com/agents"]
      tenant: ["org_01Hx…"]                         # your Tenant ID, from the console
      slack_channel_id: ["C01MZ4KVNXRT"]            # one channel, rather than the whole org
    tags: [tag:tsoidc-claude-ops]
```

**Pin `tenant`.** That one issuer signs for every Claude Tag organization, and the audience
does not save you: the console does not check that whoever registers an address owns it, so
another admin can register *your* hostname as their gateway and get tokens carrying it in
`aud`. `tenant` is the claim naming your organization; without it, their agents borrow your
tags.

A gateway address is a bare public host on 443, so put TLS in front, pass `Host` through
unchanged, and block `/.tsoidc/healthz` as above. The console's optional connection check
asks for a **2xx** on behalf of a reserved control subject it then grants no access; tsoidc
has no answer between "borrow this identity" and 403, so that check fails — use **Skip the
check**. Nothing downstream of registration depends on it.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `502 tailnet node unavailable` | The node could not join. The log has Tailscale's own message — almost always a tag with no `tagOwners` entry, or an OAuth client not allowed to apply it. |
| `401 invalid token` | Wrong issuer, audience, signature, or expired. The log says which. |
| `403 no tailnet identity is mapped` | The token is valid but matches no rule. The log has its `sub` and `iss`. |
| `404` on every path | With `endpoints`, the request's `Host` matches no endpoint's `host`. |
| Startup fails with "signs for all of its users" | A rule could match a shared issuer's tokens without pinning your organization. Add the claim the message names with an exact value, or limit the rule with `iss`. See [Shared issuers](#shared-issuers). |

## What it doesn't do

- **Per-user tailnet identity.** A machine-minted key must be tagged, so claims can become
  a *tag*, never a *user*. If the upstream needs to see `alice@example.com`, that user
  has to log a node in themselves.
- **Authorization.** tsoidc picks an identity; the tailnet grants and the upstream decide
  what it may do.
- **Mint tokens.** It is not an OAuth 2.1 authorization server, so a caller that does not
  already have a token cannot get one from it — see [Web agents and
  MCP](#web-agents-and-mcp).

Why it is shaped this way, and the security model: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Development

```sh
go test -race ./...
go build ./cmd/tsoidc
```

One test needs a real tailnet and is skipped without it: set `TS_TEST_AUTHKEY` to an
OAuth client secret that may apply `TS_TEST_TAG`, owned in the policy and allowed to
reach itself on port 80. It checks that a request proxied through a node arrives from a
peer the tailnet says wears that tag.

Pull requests get an automated review from Claude; ask follow-ups with `@claude` in a
comment. The invariants it checks — and that any change must keep — are in
[CLAUDE.md](CLAUDE.md).

MIT licensed.
