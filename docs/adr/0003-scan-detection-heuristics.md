# ADR 0003: Language/scan detection follows Veracode's real scanning constraints

Date: 2026-12-01
Status: Accepted

## Context
Veracode SAST, Pipeline Scan, and agent-based SCA do not support every
language or every project shape the same way, and the repository tree alone
is ambiguous in several places. The tool has to decide, from file paths,
Linguist byte counts, and a few targeted file reads, whether a scan applies
and how to package its input — without false positives that waste a scan or
mislead a TODO.

Specific constraints driving the detection code (`detect`, `scan_decisions`,
`SAST_*`, `SCA_*`, `IAC_*` tables):
- Veracode Static Analysis supports a documented language list
  (docs.veracode.com/r/r_supported_table); Pipeline Scan supports only a
  subset of it (docs.veracode.com/r/Pipeline_Scan_Supported_Languages).
  Languages only in Static Analysis's list are marked `POLICY_ONLY`.
- Compiled languages (Java, C#, C/C++, Swift, Flutter, Ruby, ColdFusion...)
  need their build's binary output, mapped to a `BUILD_LANGS` family, so
  Veracode can scan the artifact Veracode expects
  (docs.veracode.com/r/compilation_packaging).
- Some source languages (COBOL, Apex, PL/SQL, Classic ASP, VB6, RPG) are
  "standalone source" strong enough on their own to warrant a source
  archive even without a build step; ambiguous extensions (`.cls`, `.m`,
  `.h`, VB6/PLSQL suffixes) are only trusted when corroborating evidence
  exists (e.g. Salesforce project markers for `.cls`, an Xcode project for
  `.m`, a VB6 `.vbp`/`.vbg` project), otherwise they're dropped to avoid a
  wrong language guess.
- Classic ASP must be scanned in its own application profile, never mixed
  with DLL/EXE or other source, per Veracode guidance — so it's excluded
  from a mixed-language scan and called out as a TODO instead.
- Go is scanned one module per upload; multiple `go.mod` directories can't
  be combined, so only the shallowest module is scanned and the rest are
  reported as skipped.
- Agent-based SCA needs a real build system per ecosystem
  (docs.veracode.com/r/Agent_Based_Scans); files like `Podfile` alone
  (without `pod install`, unavailable on Linux runners) or `global.json`
  are "supporting" evidence only, not sufficient on their own. C/C++ SCA
  needs a Makefile with a real compiler invocation (gcc/g++/clang/CMake)
  and a `clean` target, or the agent's build fails; an Xcode-only Makefile
  is explicitly excluded since the agent's Make build runs on Linux.
- A Windows-only SCA runner is only chosen when strong Windows file
  evidence (`.vcxproj`, `global.asax`, ...) is corroborated by an actual
  .NET/C++/Windows-only `<TargetFramework>` (the `WINDOWS_TFM_RE` check,
  which explicitly excludes MAUI's `OSPlatform` conditions), to avoid
  forcing a slower/pricier Windows runner on portable projects.

## Decision
Keep this fairly large rule set in `veracode_inject.py` rather than
spreading it across config, and require two independent signals
(a language indicator plus corroborating project evidence) before
enabling a scan where the tree alone is ambiguous.

## Consequences
- These rules partially duplicate language-detection logic that also
  exists in `Workflow-App-per-Lang-Override` (tracked as tech debt —
  see the filed GitHub issue on keeping them in sync).
- Any change to Veracode's supported-language or build-packaging docs
  needs a matching update here; the doc URLs above are the source of truth.
