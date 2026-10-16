# 🛡️ Shared issuers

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
yourself. [Open an issue](https://github.com/ludovngh/tsoidc/issues) for a platform that
should be on the list.
