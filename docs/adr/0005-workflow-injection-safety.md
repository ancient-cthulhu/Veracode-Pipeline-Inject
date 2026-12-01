# ADR 0005: Workflow injection preserves everything outside the managed block

Date: 2026-12-01
Status: Accepted

## Context
The tool edits a workflow file it doesn't own, by inserting a managed jobs
block and (for binary SAST) one upload step inside an existing build job.
Any other change to the client's workflow — reordering, reformatting,
touching unrelated jobs — would be a correctness and trust problem for
repo owners who review the diff.

## Decision
- Insertions are computed as a list of (line, block) edits and applied
  bottom-up (`sorted(..., reverse=True)`) so earlier insertion points
  don't shift as later ones are applied; the new upload step is inserted
  right after the build step on the same line the jobs block attaches to.
- `verify_additions` re-parses the before/after YAML and asserts the only
  differences are the managed job IDs and (for binary mode) exactly one
  added step named `UPLOAD_STEP_NAME` in the build job — anything else
  raises instead of writing a corrupted result.
- A file missing a trailing newline gets exactly one added (the only
  other byte-level change permitted) so the diff stays minimal.
- If a previously-added managed block was hand-edited since, the tool
  refuses to overwrite it (raises `Skip`) unless `--force` is passed,
  since the maintainer's edit is assumed intentional until told otherwise.

## Consequences
- The verification step costs an extra YAML parse per injection, but
  makes "the tool silently broke our workflow" structurally impossible
  rather than something caught only by code review.
- `--force` exists as an explicit escape hatch for operators who want to
  overwrite a hand-edited managed block anyway (e.g. rolling out a config
  change org-wide).
