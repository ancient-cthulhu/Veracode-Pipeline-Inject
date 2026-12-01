# ADR 0006: Org-wide runs isolate per-repo failures but stop on systemic ones

Date: 2026-12-01
Status: Accepted

## Context
A run against `--target org/*` can touch hundreds of repos. One repo with
an unexpected shape (bad YAML, a weird permission edge case) must not abort
work on every other repo. Conversely, if the same error is happening on
every repo — e.g. a token that can't write workflow files — continuing to
spend the whole API budget hammering every remaining repo in the same
broken way is wasted calls, not resilience.

## Decision
- `process_repo` exceptions other than `GitHubError` are caught per-repo
  in the run loop and recorded as a `failed` result with the exception
  type/message, so one broken repo doesn't stop an org-wide run.
- A `GitHubError` with status 401 (token rejected/expired) stops the run
  immediately and tells the operator to `--resume` — this is a token
  problem, not a repo problem, and continuing would fail identically on
  every remaining repo.
- Ten repos in a row failing with the *same* HTTP 403 detail stops the run
  the same way (`same_403` streak), since that pattern means the token
  lacks a permission, not that ten repos independently lack it. A
  streak only counts consecutive terminal 403 failures; a repo skipped
  for an unrelated reason doesn't break or extend it.
- `--report` is written row-by-row and fsynced, and `--resume` skips rows
  already marked done for the current run mode, so an interrupted run
  (crash, rate limit, Ctrl-C) can continue without re-processing repos
  it already finished or re-committing changes it already made.

## Consequences
- A real one-off 403 on an unrelated repo (e.g. a disabled integration)
  does not stop the run by itself — only a sustained identical pattern
  does, so transient/unique errors are reported per-repo and a systemic
  one halts the batch instead of burning the whole rate-limit budget.
