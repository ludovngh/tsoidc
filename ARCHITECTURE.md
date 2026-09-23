# Design & plan

## 1. The problem

A Tailscale identity belongs to a **node**, not to a request.

When a peer asks "who is calling me?", it asks the control plane about the *remote
address* of the connection, and gets back a login name and a set of tags. There is no
header to set, no token to present, and nothing an application can sign to assert a
different identity than the one its node registered with.

That makes "let non-tailnet callers in" a harder problem than it first looks. The usual
shape of an identity bridge — verify a credential, translate it, attach it to the outbound
request — has no place to put the translated identity. The only lever is **which node the
request egresses from**.

So bridging N callers onto M identities means running M nodes. Everything else in this
design follows from that sentence.

## 2. Why not the alternatives

| Approach | Why not |
|---|---|
| Assert identity in a header the upstream trusts | Requires the upstream to trust a header instead of the tailnet. Now anything that can reach the upstream can claim to be anyone, and the property that made the tailnet worth using is gone. |
| One shared node for everyone | Works, and is the right answer when the caller's authorization is decided *before* this hop. But the upstream then sees one identity, so its own per-identity policy, telemetry and quotas all collapse to a single actor. |
| One proxy container per identity, managed by an orchestrator | Correct, and heavy: every identity becomes a deployment, a service and a piece of platform configuration. Fine for three identities, absurd for thirty. |
| Impersonate a real user | Not possible. An auth key minted by a machine **must** be tagged; only a human completing a login can register a node that belongs to a person. This is a hard boundary, not a gap. |

`tsnet` makes the second-to-last row cheap: a node becomes a struct literal inside one
process rather than a container outside it. That is the whole insight this project is
built on.

## 3. The design

```text
  request in                                                            request out
  ──────────                                                            ───────────
  Authorization: Bearer <jwt>
        │
        ▼
  ┌───────────────┐   iss → verifier      (auth.go)
  │ verify        │   signature, iss, aud, exp checked; unknown issuer = 401
  └───────┬───────┘
          ▼
  ┌───────────────┐   first match wins    (rules.go, pure + unit-tested)
  │ map claims    │   no match = 403, because no mapping means no identity
  │   → tag set   │
  └───────┬───────┘
          ▼
  ┌───────────────┐   key = sorted tags   (pool.go)
  │ pick the node │   hit  → reuse
  │               │   miss → mint a single-use ephemeral tagged key, join, cache
  └───────┬───────┘
          ▼
   reverse proxy over node.Dial ────────────────────────────────►  upstream
   (its own Transport; the dialer IS the identity)                 WhoIs(peer) → tags
```

Four decisions worth defending:

**Tags are a closed set, written in config.** Templating a tag from a claim
(`tag:user-{{.email}}`) is the feature everyone asks for first. It cannot work: a tag the
tailnet policy does not own cannot be applied, so a templated tag turns a configuration
error into a runtime failure — and it turns a claim the issuer controls into a request for
privileges. Every identity the bridge can borrow is therefore visible in one file, next to
the policy that grants it.

**One node per tag *set*, not per caller.** The tag set is exactly what the upstream sees,
so two callers mapping to the same tags are already indistinguishable there and may share
a node. Two callers mapping to different tags must never share one. The pool key is the
sorted tag list, which is also how Tailscale names a tagged node's identity.

**One `http.Transport` per node.** The dialer *is* the identity. A shared transport would
pool connections across identities and eventually hand one caller another's node — the
kind of bug that is invisible until it is a breach.

**Keys are single-use and expire in minutes.** A key is minted per bring-up, consumed
seconds later, and the node is ephemeral, so nothing long-lived is stored and nothing has
to be revoked when a node goes away.

## 4. Deployment shapes

- **Single identity.** One static tagged auth key, one rule. No Tailscale API access
  needed. This is the "we just need CI to reach the internal API" case.
- **Several identities.** An OAuth client with `auth_keys` scope, one rule per identity
  class. The common case, and what the pool exists for.
- **Behind an existing gateway.** If something in front already authenticates callers,
  point each of its routes at its own tsoidc instance (or rule) and let *its* policy decide
  who reaches which. tsoidc then does mapping only, and the rules stay trivial.

## 5. Security model

What tsoidc is: a **mapping** component. It decides which tailnet identity a verified
caller borrows. It does not decide what that identity may do — the tailnet policy and the
upstream's own authorization do, and they remain the real boundary.

What it holds: credentials that can mint nodes for every tag it is permitted to apply.
An attacker who owns the process can therefore become any identity in that set — but not
one outside it. Give its OAuth client the narrowest tag set that works; that set is the
blast radius, and it is enumerable.

What it never holds: user credentials, refresh tokens, or long-lived node keys.

Deliberate fail-closed choices, each of which could plausibly have gone the other way:

- An issuer with no configured audience is rejected at load — an unbound token is
  replayable against anything that trusts the issuer.
- A rule with no claim constraints is rejected at load — it would match every token.
- An unmapped caller gets 403 rather than a default identity.
- `*` is a trailing wildcard only.
- The caller's token is **not** forwarded upstream by default, and caller-supplied
  `X-Forwarded-*` headers are stripped rather than passed on.

## 6. Status and plan

**v0.1 — what exists now.** Verify, map, pool, proxy. Multi-issuer OIDC with discovery and
JWKS caching. OAuth-client key minting, ephemeral nodes, idle reaping. Streaming-safe
(`FlushInterval: -1`). `/healthz`. Unit tests on the mapping, validation and naming logic.

**v0.2 — operability.** Prometheus metrics (requests by rule and status, node bring-up
latency and failures, live node count). Structured access logging behind a flag. Optional
per-rule upstream, so one instance can front several services. A `-check` mode that
validates config and verifies the OAuth client can apply every tag a rule names — turning
the most common production failure into a startup error.

**v0.3 — per-user identity (only if it earns its place).** A node registered by the *user*
through an interactive login, held per principal, so the upstream sees a person rather than
a tag. This unlocks per-user policy upstream and is the only way to do so — at the cost of
holding a node whose scope is that user's full ACL, which cannot be narrowed by a tag
(tagging replaces user ownership). It changes the security model in §5 materially, so it is
a decision, not an increment.

**Non-goals.** Authorization. Token exchange or credential storage. Being a general
reverse proxy. Anything that requires the upstream to trust a header.

## 7. Testing

The mapping, validation and naming logic is pure and unit-tested — that is where the
security-relevant decisions live, and it needs no network.

The bring-up path (key minting, joining, dialing) needs a real tailnet and is currently
untested. The plan for it: a `TS_TEST_*`-gated integration test that mints a key for a
disposable tag, brings a node up, dials a `tsnet` echo server running under a second tag,
and asserts the server's `WhoIs` of the peer reports the expected tags. That single
assertion is the project's actual contract; everything else is plumbing.
