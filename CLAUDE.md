# tsoidc

A reverse proxy that verifies an OIDC bearer token, maps its claims to Tailscale tags,
and forwards the request from a `tsnet` node wearing exactly those tags. It is an
identity broker: a bug here hands a caller someone else's tailnet identity. Read
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for why it is shaped this way.

## Open source first

tsoidc is the self-hosted edition of a hosted product, not a stripped-down core of it.
Whatever the hosted version needs, this repo must stay easy to use, easy to run and well
documented on its own:

- Every request-path feature lands here first; the hosted version adds only a control
  plane (accounts, dashboard, hostnames, billing).
- One carve-out, owner decision of 2026-10-07: the OAuth 2.1 front door for web agents
  is hosted-only. It is a service *in front of* tsoidc, not a feature of tsoidc — it
  mints tokens, and this repo only ever verifies tokens someone else minted. Nothing
  about it lands here and nothing here bends to accommodate it: it drives a tenant's
  tsoidc through the config file, as one more issuer. The day it needs a flag, an
  endpoint or a branch inside this repo is the day the line moved again — stop and raise
  it rather than writing it.
- The hosted control plane drives tsoidc only through what a self-hoster has: the config
  file, the environment and signals. No hosted-only flags, endpoints or code paths.
- One command with a handful of flags still gets someone from zero to a working bridge.
  A new feature is optional, has a safe default, and must not lengthen the quick start.
- A feature is not done until `README.md`, or the `docs/` page it links, explains it to someone who has never heard of
  the hosted version.

## Commands

```sh
go build ./...
go vet ./...
go test -race ./...
gofmt -l .        # must print nothing
TS_TEST_AUTHKEY=… TS_TEST_TAG=tag:… go test -run TestTailnetIdentity ./...   # real tailnet
```

## Layout

One binary; the request path is split into internal packages that import in one
direction: `rules` ← `config` ← `auth`, `tailnet`; `rules` ← `pool`; `server` on top.

| Path | Owns |
|---|---|
| `cmd/tsoidc` | `main`, flags + file + env → `Config` |
| `internal/config` | `Config`, defaults, file loading, validation, shared issuers |
| `internal/rules` | claims → tags (pure), `TagKey` |
| `internal/auth` | OIDC verification |
| `internal/pool` | one node per tag set: bring-up, in-flight counting, idle reaping |
| `internal/tailnet` | joining with `tsnet`, and the per-node reverse proxy |
| `internal/server` | HTTP server, reload, routing by `Host`, and the request path |
| `examples/` | `tsoidc.example.yaml`, kept valid by `TestExampleConfigIsValid` |
| `docs/` | `ARCHITECTURE.md` |

## Invariants

Each of these is a security property. A change that breaks one is a bug, even if the
tests pass.

1. **One `http.Transport` per node, never shared.** The dialer is the identity; a
   shared transport pools connections across identities.
2. **Pool key is the sorted tag set** (`rules.TagKey`). Different tag sets never share a node.
3. **No match is a deny.** No default rule, no fallback identity, no "allow if no rules",
   no fallback endpoint for an unknown `Host`.
4. **Tags are a closed set from config.** Never derived from a claim, header or path.
5. **Fail closed at startup:** an issuer with no audience, a rule with no claims, a rule
   that can match a shared issuer without pinning its customer claim, an unknown config
   key and a malformed tag are all errors.
6. **The unverified `iss` only selects a verifier.** Every claim used for a decision comes
   from a token whose signature, issuer, audience and expiry were checked.
7. **Upstream gets no caller credentials or forwarding headers:** `Authorization` is
   stripped unless `passAuthorization`, and `X-Forwarded-*` / `Forwarded` always are.
8. **The Tailscale credential is environment-only.** Never a flag, a config key, or a log line.
9. **Caller-facing errors are terse; logs are detailed.** A response must not tell a
   caller *why* their token failed.
10. **`*` is a trailing wildcard only.**

## Conventions

- Standard library first. A new dependency needs a reason in the PR description.
- The code is the documentation. Prefer a clear name or a small function over a comment.
- Keep comments short and rare: one line on *why*, only where the code can't say it —
  a security reason, a non-obvious constraint, a link to an upstream issue. Never restate
  what the code does.
- Tests are table-driven and need no network. Security decisions get a test for the
  deny path, not just the allow path.
- User-visible behaviour changes update `README.md` or its `docs/` page, and `examples/tsoidc.example.yaml` if the
  config schema changes (`TestExampleConfigIsValid` enforces the latter).

## Reviewing a PR

Report, in this order of importance:

1. **Breaks an invariant above.** Always, with the invariant's number.
2. **Correctness:** races in `internal/pool` (fields read after `ready` must be written
   before it closes, or under `p.mu`), leaked nodes or goroutines, wrong HTTP status,
   error paths that fail open.
3. **Missing tests** for a new decision or a new deny path.
4. **Docs out of sync** with behaviour.

Do not comment on formatting (gofmt owns it), naming preferences, or style the
surrounding code already uses. Do not restate what the diff does. If nothing reaches the
bar, say so in one line — an empty review is a good outcome, not a failure.

For each finding: the file and line, what goes wrong, and a concrete input or sequence
that triggers it. If you can't name a trigger, it is a question, not a finding — ask it
as one.
