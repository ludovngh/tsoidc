# 🤖 AI agents and MCP

Putting tsoidc in front of an MCP server, and letting Claude agents call services on your tailnet.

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
(see *Open source first* in [CLAUDE.md](../CLAUDE.md)).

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
unchanged, and block `/.tsoidc/healthz` (see [the health check](configuration.md#reference)). The console's optional connection check
asks for a **2xx** on behalf of a reserved control subject it then grants no access; tsoidc
has no answer between "borrow this identity" and 403, so that check fails — use **Skip the
check**. Nothing downstream of registration depends on it.
