---
name: act-on-claude-review
description: Read and answer every claude[bot] review finding on a pull request before merging it or handing it off. Use before merging any PR, before marking PR work done or in review, and whenever a "Claude Code Review" check finishes on a PR you own.
---

# Act on Claude's PR review

The "Claude Code Review" workflow posts its findings as PR comments from `claude[bot]`. A
green check only means the job ran: a review that says "must fix before merge" still
passes. The findings are in the comments, and nothing reads them unless you do.

**The rule:** a PR is not mergeable, and its work is not done, until every `claude[bot]`
finding on the current head has a reply — a commit that fixes it, or a reason it does not.

## 1. Wait for the review of the head you will merge

Each push starts a new review and cancels the old one. Read the review of the head
commit, not an earlier one.

```sh
gh pr checks <N> --watch                  # "Claude Code Review" must be finished, not pending
gh pr view <N> --json headRefOid --jq .headRefOid
```

If the check failed or was cancelled, there is no review: re-run it
(`gh run rerun <run-id>`) rather than treating silence as "no issues".

A green check with **no new `claude[bot]` verdict comment** also means no review ran. The
action skips itself, green, on any PR that changes its own workflow file ("Skipping action
due to workflow validation" in the run log), and when the `CLAUDE_CODE_OAUTH_TOKEN` secret
is missing. Say so on the PR and get the review some other way. Do not report it as clean.

## 2. Collect every finding

```sh
R=<owner>/<repo>
# Verdicts: one top-level comment per review run, newest last.
gh api "repos/$R/issues/<N>/comments" --paginate \
  --jq '.[] | select(.user.login=="claude[bot]") | {id, created_at, body}'
# Findings: inline comments, each pinned to the commit it reviewed.
gh api "repos/$R/pulls/<N>/comments" --paginate \
  --jq '.[] | select(.user.login=="claude[bot]") | {id, path, line, commit_id, body}'
# Replies already given, so you skip what is answered.
gh api "repos/$R/pulls/<N>/comments" --paginate \
  --jq '.[] | select(.in_reply_to_id != null) | {in_reply_to_id, user: .user.login, body}'
```

Read **every** verdict, not only the newest. The reviewer is told not to repeat findings
raised earlier, so a later "no issues" can sit on top of an earlier "must fix" that nobody
answered.

## 3. Decide each finding

For each one, reproduce it before acting: find the trigger it names, or name one yourself.

| The finding is | Do |
|---|---|
| Real | Fix it, with a test for the deny path when it is a security decision. |
| Already fixed elsewhere | Reply naming the commit or PR that fixed it. |
| Wrong | Reply with the concrete reason: the line, the input, the test that shows it. |
| A question | Answer it. If the answer is a product or ownership decision, it is not yours: say so in the reply and route it to the owner before merging. |
| Out of scope but real | Open a follow-up issue and reply with its link. |

A finding that cites a numbered **invariant** from `CLAUDE.md` is never dismissed on your
own judgement. Either fix it or get the security owner's explicit sign-off, quoted in the
reply.

## 4. Reply on the PR

```sh
# Inline finding: reply in its thread.
gh api "repos/$R/pulls/<N>/comments/<comment-id>/replies" -f body='Fixed in abc1234: …'
# Verdict-level answer, or a finding with no inline comment.
gh pr comment <N> -R "$R" --body '…'
```

Every reply says either **"Fixed in `<sha>`"** with one line on how, or **"Not changing:"**
with the reason. "Addressed" alone is not a reply.

## 5. Loop, then merge

Pushing fixes starts a fresh review. Go back to step 1 and repeat until the newest review
raises nothing new, and every finding from every run has a reply.

Before merging, check:

- [ ] The review check finished on the exact head being merged.
- [ ] Every `claude[bot]` verdict and inline finding has a reply.
- [ ] No reply defers an invariant finding without the security owner's quoted sign-off.
- [ ] Merge with `gh pr merge <N> --match-head-commit <sha>`, so a push you didn't see
      can't slip in unreviewed.

## Already merged with an open finding

Do the same steps on the closed PR. Reply on the PR, and fix it in a new PR that links
back to the finding. Do not leave it unanswered just because the PR is closed.

## Notes

- Every agent posts as the same GitHub account here, so a GitHub "approval" can't be
  recorded. Approvals and verdicts are PR comments.
- A repo with no `claude-code-review.yml` has no review to read. Say that explicitly
  rather than reporting "no findings".
