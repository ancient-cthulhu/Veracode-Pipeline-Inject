# ADR 0002: Actions referenced by tag by default, pinned to SHA on request

Date: 2026-12-01
Status: Accepted

## Context
Injected workflow jobs call third-party and first-party GitHub Actions
(`actions/checkout`, `veracode/veracode-sca`, etc.). Pinning every action to
an immutable commit SHA is the safer supply-chain practice, but it makes the
generated YAML far less readable and harder for a maintainer to diff/update
by hand, and requires extra API calls to resolve tags to SHAs.

## Decision
`ACTIONS` holds human-readable `owner/repo@tag` references used by default.
`--pin-sha` resolves each tag to a commit SHA at run time (via
`pin_actions`), trading a few extra API calls for supply-chain pinning, and
is opt-in rather than the default.

## Consequences
- Default-mode workflows are readable but trust the tag not moving to a
  malicious commit between runs (standard GitHub Actions trust model).
- `--pin-sha` users accept slightly less readable output and extra
  GitHub API calls at generation time in exchange for pinned, auditable
  action references.
