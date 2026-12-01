# ADR 0001: YAML parsing hardened against alias bombs and 1.1 bool quirks

Date: 2026-12-01
Status: Accepted

## Context
The tool parses GitHub Actions workflow YAML it does not control (target
repos' own files). PyYAML's SafeLoader is vulnerable to "alias bomb" inputs:
a small file with nested YAML anchors/aliases can expand to billions of
nodes in memory. Separately, YAML 1.1 (PyYAML's default) parses a bare `on:`
key as the boolean `True`, which collides with the GitHub Actions `on:`
trigger key and breaks workflow parsing. Anchors also need to be told apart
from unrelated uses of `&` (shell `&&`/`&>`, or a literal ` & ` in text).

## Decision
- A custom `_Loader` strips the YAML 1.1 boolean resolver so `on:` stays a
  string key, matching how GitHub Actions actually parses it.
- `_ANCHOR_RE` only treats `&` as an anchor when preceded by whitespace,
  `[`, `{`, or `,`, so `&&`, `&>`, and ` & ` are not mistaken for anchors.
- A YAML file is only alias-bomb-checked (`_check_alias_expansion`) when
  `_ANCHOR_RE` finds a real anchor; most files skip this cost entirely.
  The check composes the tree once (aliases stay shared nodes during
  `yaml.compose`, so this is cheap) and rejects inputs whose expanded node
  count would exceed `MAX_YAML_NODES` (200,000 — real workflows stay far
  below this; alias bombs expand to billions).

## Consequences
- Workflows with legitimate large anchor/alias usage near the threshold
  would need `MAX_YAML_NODES` raised; it is a single constant.
- The custom loader must be kept if PyYAML's default YAML 1.1 bool
  resolution ever changes upstream — re-check this decision if PyYAML
  changes its default loader behavior.
