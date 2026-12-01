# ADR 0004: GitHub API client is serial, rate-aware, and treats retries as idempotent

Date: 2026-12-01
Status: Accepted

## Context
This tool can run across an entire GitHub org, making many REST and
GraphQL calls per repo, and writing workflow files/branches. GitHub
enforces both primary (hourly) and secondary (per-minute, abuse-detection)
rate limits, and a dropped connection after a write has already landed
server-side must not be retried as a brand-new write (which would either
fail or duplicate the change).

## Decision
- One GraphQL query (`fetch_snapshot`/`SNAPSHOT_QUERY`) fetches languages,
  both branch heads, and every workflow file on both refs per repo,
  replacing 4+ REST calls; blob text is only trusted when it hashes to the
  blob's own `oid` (`git_blob_sha`), otherwise it's re-read byte-exact over
  REST. If GraphQL is rejected outright (e.g. an older GHES schema) the
  client falls back to REST for the rest of the run.
- `GitHub._before`/`_pace_write` track remaining budget from response
  headers and pause before exhausting it, rather than failing and asking
  the operator to re-run; `WRITES_PER_MINUTE`/`WRITES_PER_HOUR` bound
  content-creating requests under GitHub's documented secondary limits.
- Writes that could have landed despite a failed response are treated as
  idempotent, not blindly retried: creating `refs/heads/<branch>` checks
  for a 422 (already exists) and compares its SHA to what this run would
  have created; committing a file checks a 409 by re-reading the file and
  comparing content, since a retried request whose first attempt actually
  succeeded looks identical to a conflict from someone else's change.
- A run only reads detection signals from the default branch (the branch
  being written to may hold the tool's own prior edits, which must be
  preserved, not re-detected from).

## Consequences
- The client is intentionally serial per repo (not parallelized) so the
  hourly budget and secondary limits are easy to reason about across an
  org-wide run.
- The idempotency checks add complexity but let `--resume` safely re-run
  after a crash or rate-limit stop without risking duplicate commits or
  orphaned branches.
