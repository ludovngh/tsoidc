# ⚙️ Configuration

Everything tsoidc can be told, by flag or by file. New here? Start with the [quick start](../README.md#-getting-started).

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
  [Shared issuers](shared-issuers.md).

For several rules or issuers, use a file — same keys as the flags, and flags override it.
See [`examples/tsoidc.example.yaml`](../examples/tsoidc.example.yaml):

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
- `iss` and the [shared-issuer pins](shared-issuers.md) are read at the top level only. A nested path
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
