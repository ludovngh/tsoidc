# Design

## The problem

A Tailscale identity belongs to a **node**, not to a request. When a peer asks "who is
calling me?", it asks the control plane about the *remote address* of the connection.
There is no header to set and nothing an application can sign to claim a different
identity than the one its node registered with.

So the usual shape of an identity bridge — verify a credential, translate it, attach it
to the outbound request — has nowhere to put the translated identity. The only lever is
**which node the request leaves from**, and bridging N callers onto M identities means
running M nodes. `tsnet` makes that cheap: a node is a struct inside one process, not a
container outside it.

| Alternative | Why not |
|---|---|
| Assert identity in a header the upstream trusts | Anything that can reach the upstream can then claim to be anyone, and the property that made the tailnet worth using is gone. |
| One shared node for everyone | Right when authorization is decided before this hop, but the upstream's per-identity policy, telemetry and quotas collapse to one actor. |
| One proxy container per identity | Correct and heavy: every identity becomes a deployment. Fine for three, absurd for thirty. |
| Impersonate a real user | Not possible. A machine-minted auth key must be tagged. |

## The request path

```text
  Authorization: Bearer <jwt>
        │
        ▼
  pick endpoint   server     by Host; unknown Host = 404
        │
        ▼
  verify          auth       that endpoint's issuers: signature, iss, aud, exp; unknown issuer = 401
        │
        ▼
  map claims      rules      first match wins; no match = 403
  → tag set                  pure, unit-tested
        │
        ▼
  pick the node   pool       key = sorted tags; miss → tsnet joins with those tags
        │
        ▼
  reverse proxy   tailnet    over node.Dial ─────────────────────────►  upstream: WhoIs(peer) → tags
```

Each step is a package under `internal/`. `cmd/tsoidc` and `internal/config` turn flags,
an optional file and the environment into a validated `Config`; `internal/server` wires
the steps into an HTTP server.

## Decisions worth defending

**Tags are a closed set, written in config.** A tag templated from a claim cannot work:
the tailnet policy must own a tag before it can be applied, so templating turns a config
error into a runtime failure and lets a claim the issuer controls request privileges.

**One node per tag *set*, not per caller.** The tag set is exactly what the upstream sees,
so callers mapping to the same tags are already indistinguishable there and may share a
node. Callers mapping to different tags must never share one.

**One `http.Transport` per node.** The dialer *is* the identity. A shared transport would
pool connections across identities and eventually hand one caller another's node.

**Nothing long-lived is minted.** With an OAuth client secret, tsnet mints a single-use,
ephemeral key per node at join time. Nodes deregister when closed, so nothing has to be
revoked or cleaned up.

**The credential is environment-only.** Not a flag (visible in `ps`), not the file (ends up
in a repo).

## Security model

tsoidc is a **mapping** component. It decides which tailnet identity a verified caller
borrows; the tailnet policy and the upstream decide what that identity may do, and they
remain the real boundary.

It holds a credential that can mint nodes for every tag its OAuth client may apply. An
attacker who owns the process can become any identity in that set, but none outside it.
That set is the blast radius, and it is enumerable: give the OAuth client the narrowest one
that works. It never holds user credentials, refresh tokens or long-lived node keys.

Fail-closed choices, each of which could plausibly have gone the other way:

- An issuer with no audience is rejected at startup — an unbound token is replayable.
- A rule with no claim constraints is rejected at startup — it would match every token.
- A rule that could match a shared issuer (GitHub Actions, GitLab.com, Google…) without
  pinning the claim that names the customer is rejected at startup — it would admit
  everyone else on that platform.
- Each endpoint has its own issuers and audiences, so a token bound to one endpoint is
  rejected at another, and an unknown `Host` is a 404 rather than a default endpoint.
- Unknown keys in the config file are rejected — a typo in a security config is not
  silently ignored.
- An unmapped caller gets 403, not a default identity.
- `*` is a trailing wildcard only.
- The caller's token is not forwarded upstream unless asked, and caller-supplied
  `X-Forwarded-*` / `Forwarded` headers are stripped.
- The default listen address is loopback.

## Testing

Everything but the tailnet itself is tested without a network:

- **Claim matching, config validation, flag parsing**: pure functions.
- **Token verification** against an OIDC provider running in the test: forged issuer,
  wrong audience, expiry.
- **The request path** with a fake verifier and pool: every status code, the request log
  line for each outcome, that a denied caller never reaches the pool, routing by `Host`
  and by listener,
  and that a stream reaches the caller before the upstream finishes it.
- **Reload**: a removed rule denies its callers at once; a broken config, a failed
  discovery or a restart-only change leaves the old config in force.
- **The proxy**: caller credentials and forwarding headers never reach the upstream.
- **The pool** with a fake join: one node per tag set, a node serving a stream is never
  reaped, and a replacement node never starts while the one it replaces is still closing.

`tailnet.Join` itself needs a real tailnet. `TestTailnetIdentity`, skipped unless
`TS_TEST_*` variables are set, brings a node up under a disposable tag, dials a `tsnet`
echo server, and asserts that the server's `WhoIs` of the peer reports that tag. That one
assertion is the project's actual contract.

## Not yet

Ideas that have been thought through but not built, roughly in order of usefulness:

- `tsoidc explain --token` — which rule matches, and why the others don't.
- Prewarming nodes at startup, with `/.tsoidc/healthz` failing until they are up (for
  sidecars).
- Per-rule path allowlists.
- Per-user identity — a node the user logs in themselves, so the upstream sees a person.
  This changes the security model above rather than extending it: such a node's scope is
  that user's full ACL and cannot be narrowed by a tag.

**Non-goals:** authorization, credential storage, being a general reverse proxy, and
anything that requires the upstream to trust a header.
