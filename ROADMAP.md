# Roadmap

Four questions drive this: can it run as a sidecar, can it bootstrap itself from one
declarative file, what would a control plane look like, and how does it sit behind a
gateway so a browser login can reach a tailnet service from the public internet.

They turn out to be the same question asked at four sizes, and the answer that keeps
recurring is: **keep the data path a single self-contained process, and push everything
declarative to the edges of it.**

---

## 1. Small enough to be a sidecar

### Where it stands

The binary is **22 MB** stripped. I tried trimming it with Tailscale's `ts_omit_*` build
tags — dropping SSH, the web client, Taildrive, Taildrop, TAP, kube, AWS, captive-portal
detection, systray, exit-node support and a dozen more — and got **21 MB**. About 5%.

Two of those tags don't compile with `tsnet` at all (`ts_omit_serve` and `ts_omit_acme`
remove methods `tsnet` itself calls), which is worth knowing before anyone spends an
afternoon on it.

So: **binary trimming is not the lever.** The weight is netstack, WireGuard and the
control-plane client — the things that make it a tailnet node, which is the entire point.
The lever is RSS, and RSS scales with the *netmap* (how many peers the tailnet has), not
with the size of this program.

### Plan

- **Measure honestly first.** Publish RSS at rest and under load, for a 10-peer, 100-peer
  and 1000-peer tailnet. Until that table exists, "small enough to be a sidecar" is a
  hope. It is the first thing I'd do with a real tailnet in hand.
- **A `single` profile.** One rule, one static tagged auth key, no Tailscale API client,
  no pool bookkeeping, no reaper. The sidecar case doesn't need the pool — a sidecar has
  exactly one identity, which is the pod's.
- **Prewarm + honest readiness.** Bring the configured nodes up at start and keep
  `/healthz` failing until they are, so the app beside it never sees a cold-start 502.
  Today `/healthz` says ok with zero nodes up, which is wrong for a sidecar.
- **Bind to loopback in sidecar mode.** The app talks to `127.0.0.1:8080`; nothing else
  should be able to.
- **Kubernetes-native sidecar** (`initContainers` with `restartPolicy: Always`), so it
  starts before the app and outlives it during shutdown. `emptyDir` for state — the nodes
  are ephemeral, so there is nothing worth persisting.

```text
  ┌─────────────── pod ────────────────┐
  │  app ──► 127.0.0.1:8080            │
  │            │                       │      one node, one identity,
  │         tsoidc (sidecar)───────────┼────► which IS this workload's
  │            emptyDir state          │      tag set
  └────────────────────────────────────┘
```

The nice property that falls out: as a sidecar, the tailnet identity **is** the workload's
identity. No mapping rules, no OIDC, no pool — the degenerate case of the whole design.

---

## 2. Declarative bootstrap

One file describes the bridge today. What it does *not* describe is the half that lives
tailnet-side — and that half is where every first deployment fails.

### The gap

A tag in `rules:` is inert until the tailnet policy owns it (`tagOwners`) and grants it
somewhere (`grants`). Nothing in the config file can cause that, so the two drift, and the
drift surfaces as a 502 at request time rather than an error at deploy time.

### Plan

- **`tsoidc validate`** — parse, default, validate, print the effective config. No network.
- **`tsoidc doctor`** — the live preflight: reach every issuer's discovery document, mint
  and immediately revoke a key for every tag any rule names (which is the only real proof
  the OAuth client may apply it), bring one node up, and dial the upstream through it.
  This turns the most common production failure into a 30-second command.
- **`tsoidc policy render`** — emit the `tagOwners` and `grants` fragment implied by the
  rules, for pasting or PR-ing into the tailnet policy file. `--apply` can `PUT` it via the
  API with `If-Match`, but printing is the default: a shared policy file is not a thing a
  sidecar should be silently rewriting.
- **`tsoidc explain <claims.json>`** — show which rule matches, and for the ones that
  don't, which constraint failed. Claim mapping is where people will actually get stuck;
  this is the tool that unsticks them.
- **Hot reload** on `SIGHUP` and on file change, validating before swapping. Rules change
  more often than anything else, and a restart drops every node (and so every live stream).
- **Secret refs** beyond `${ENV}`: `file:/run/secrets/...` for mounted secrets.
- **Per-rule upstream and path allowlist**, so one instance can front several services and
  a rule can be narrowed to the paths it needs.

---

## 3. What a control plane looks like

The temptation is a server that pushes config to agents. That's the wrong shape: it needs
inbound reachability to every sidecar, it fails closed in the worst way (an unreachable
agent runs stale forever and nobody knows), and it makes the control plane a hard
dependency of the data path.

**Pull, with ETags.** Each instance polls a config URL, sends `If-None-Match`, and applies
a new revision only if it validates. Firewall-friendly, works identically for a sidecar in
a cluster and a binary on a laptop, degrades to "keep running the last good config" when
the control plane is down, and the control plane can be a static file on object storage
before it is ever a service.

```text
  ┌──────────────┐   rules, issuers,      ┌────────────────┐
  │ control plane│   upstreams, tags      │ tsoidc #1      │ GET /config, If-None-Match
  │              │◄───────────────────────┤ tsoidc #2      │ 304 → keep running
  │ - config API │   (pull, ETag)         │ tsoidc #n      │ 200 → validate, swap
  │ - policy sync│                        └────────────────┘
  │ - audit      │
  └──────┬───────┘
         │ renders tagOwners + grants
         ▼
   tailnet policy file  ──► the other half of every mapping, kept from drifting
```

Three layers, each usable without the next:

1. **A file.** What exists. Fine for one instance; fine forever for a sidecar.
2. **Kubernetes.** A Helm chart (Deployment or sidecar patch, ConfigMap, Secret), then
   optionally a `TailnetMapping` CRD and a small operator that renders the ConfigMap. The
   operator belongs in a *separate binary* — a sidecar should never link a Kubernetes
   client it doesn't use.
3. **A hosted control plane.** The config API above, plus the two things a file cannot do:
   **keep the tailnet policy in sync** with the mappings, and **keep an audit log** of who
   changed which claim→tag mapping and when. Those are the genuinely hard parts; a UI that
   edits YAML is not.

**Making it easy to configure** is mostly not a control-plane problem, though. It is
`doctor`, `explain`, and error messages that name the missing `tagOwners` entry. A wizard
that generates a config you can't debug is worse than a config file and a good preflight.

---

## 4. Browser login from the public internet

The goal: someone with an Okta account, on the open internet, opens a browser and reaches
a service that only exists on the tailnet — without joining it.

### The insight

**This already works, with no new code in tsoidc**, as long as whatever terminates the
browser session hands us a *verifiable token* rather than a header we'd have to trust.

```text
   browser          gateway (public)                tsoidc                 tailnet
   ───────          ────────────────                ──────                 ───────
   GET /app  ──►  no session → 302 to Okta
                  ◄── code → session cookie
                  Authorization: Bearer <id_token> ──►  verify (iss, aud, sig)
                                                        claims → tag:app-users
                                                        │
                                                        └─► node ──────────► service
                                                                              WhoIs(peer)
```

- **oauth2-proxy** with `--set-authorization-header=true` puts the ID token in
  `Authorization: Bearer …`. tsoidc verifies it exactly as it verifies a CI token today.
  Nothing new.
- **Envoy Gateway** does OIDC natively in its `SecurityPolicy` CRD and can forward the ID
  token, so a `SecurityPolicy` on the route plus an `HTTPRoute` whose `backendRef` is
  tsoidc is the whole deployment.
- **Traefik** uses `forwardAuth` to oauth2-proxy, then routes to tsoidc as an ordinary
  service.
- **Gateway API's own ExternalAuth** (GEP-1494) is in the *experimental* channel and
  shipping in implementations now (Cilium 1.20, Sept 2026; Istio in progress). It is an
  *authorization* hop — it calls an auth service and then forwards the request to the
  route's backend — so it is not how tsoidc itself is wired in: tsoidc carries the traffic
  onto the tailnet. **tsoidc is always a backend, never a filter.** But the filter and the
  backend compose, which is the interesting part (below).

### ExternalAuth + oauth2-proxy + tsoidc

This composes, and it is the Gateway-API-native version of the pattern:

```text
   browser ──► HTTPRoute /app
                 │ filter: ExternalAuth ──► oauth2-proxy /oauth2/auth
                 │                            200 + Authorization: Bearer <id_token>
                 │ allowedResponseHeaders: [Authorization]
                 ▼
               backendRef: tsoidc ──► verify → map → node ──► tailnet service
```

The load-bearing detail is `allowedResponseHeaders`: GEP-1494 says it "specifies what
headers from the authorization response will be copied into the request to the backend".
Pair it with oauth2-proxy's `--set-authorization-header=true`, which puts
`Authorization: Bearer <id_token>` on the `/oauth2/auth` response, and tsoidc receives a
**verifiable token** rather than a header it would have to trust. No `trustedHeaders`
mode, no new code, and the identity is still checked against the issuer's JWKS at the last
hop.

Four things that will bite, in the order they will bite:

1. **The unauthenticated path.** `/oauth2/auth` answers **401, not a 302 to Okta** — it is
   built for `auth_request`-style callers. Something has to turn that 401 into a redirect
   to `/oauth2/start?rd=…`. nginx does it with `error_page`, Traefik with an `errors`
   middleware; **Gateway API has no standard equivalent**, and GEP-1494 does not specify
   whether the auth service's response is returned to the client verbatim. So the redirect
   half is implementation-dependent today even though the token half is portable.
2. **The callback route.** `/oauth2/*` needs its own HTTPRoute to oauth2-proxy on the same
   hostname, **without** the ExternalAuth filter, or the login flow authenticates itself in
   a loop.
3. **Token freshness.** The session cookie and the ID token expire on different clocks.
   Once the ID token is past `exp`, tsoidc correctly 401s a user whose cookie is still
   valid. Set `--cookie-refresh` below the ID token's lifetime.
4. **Audience.** The ID token's `aud` is oauth2-proxy's Okta client ID, so that value —
   not tsoidc's own name — goes in `issuers[].audiences`.

**The wiring that avoids all four:** run oauth2-proxy as an ordinary reverse proxy in front
of tsoidc (`--upstream=http://tsoidc:8080 --pass-authorization-header=true`) and give the
gateway one plain route to it. It owns the redirect, the callback, the cookie and the
refresh, because it is in the request path rather than beside it. Envoy Gateway's
`SecurityPolicy` OIDC is the same shape with the proxy folded into the gateway.

Use ExternalAuth when the gateway is already doing ext-auth for everything else and you
want one consistent mechanism; use the reverse-proxy wiring when you just want the browser
case to work.

So v0.4 is mostly **documentation and example manifests** — Envoy Gateway, Traefik, and
plain oauth2-proxy — not features.

### The two features it does need

- **`trustedHeaders` mode**, for stacks that can only pass `X-Auth-Request-Email` and
  friends. Opt-in, off by default, and refuses to start unless it is also told which peers
  may assert them. Trusting a header is a real downgrade and the config should feel like one.
- **A built-in RP mode** (authorization code + PKCE, cookie session) so a sidecar can do
  browser login with no companion pod. Worth it only if the no-companion case is real —
  it duplicates oauth2-proxy, and duplicating an auth component is how auth bugs are born.

### The part that deserves a warning in the docs

Putting a public front door on a tailnet service means **the tailnet ACL is no longer the
perimeter — the OIDC session is.** Everything the tailnet was quietly doing for you now has
to be done explicitly:

- a path allowlist per route, so the whole upstream isn't exposed because one page was;
- the narrowest tag per audience, so a browser group's node can reach one service and not
  the tailnet;
- short sessions, and `Secure`/`HttpOnly`/`SameSite` cookies at the gateway;
- an audit trail that joins OIDC subject → rule → tag → upstream request, because the
  upstream's own logs now show a shared tag identity, not a person.

---

## 5. Sequence

| | Theme | Contents |
|---|---|---|
| **v0.2** | Sidecar fitness | `single` profile, prewarm + honest readiness, loopback bind, metrics, published RSS numbers |
| **v0.3** | Declarative bootstrap | `validate` / `doctor` / `explain` / `policy render`, hot reload, secret refs, per-rule upstream + path allowlist |
| **v0.4** | Public front door | Envoy Gateway / Traefik / oauth2-proxy patterns + manifests, `trustedHeaders` (opt-in), optional built-in RP mode |
| **v0.5** | Fleet | Helm chart, pull-based config with ETag, optional CRD + operator (separate binary), audit log |
| **v1.0** | Stability | Config schema frozen, integration test against a real tailnet in CI, released binaries and images |

Running alongside all of it, and gated on a decision rather than a version: **per-user
tailnet identity** (a node the user logs in themselves, so the upstream sees a person
rather than a tag). It is the only way to get per-user policy upstream, and it changes the
security model — see `ARCHITECTURE.md` §5.

**Non-goals, restated:** authorization, credential storage, being a general reverse proxy,
and anything that requires the upstream to trust a header by default.
