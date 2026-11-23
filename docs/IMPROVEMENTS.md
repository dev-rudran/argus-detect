# Improvement backlog

Captured 2026-11-23. Priorities: **P1** correctness/security, **P2** capability,
**P3** polish. Keep the existing suite green and add tests for every change.

## P1

- **Strict typing.** Add `src/argus/py.typed`, `[tool.mypy]` with `strict = true`,
  and a CI step. Definition of done: `mypy src` is clean.
- **Python 3.14 in CI.** Add `"3.14"` to the matrix; verify the attack corpus
  still produces the same 43 alerts.
- **Rule test harness.** Add `argus rules test --fixtures DIR` that runs each rule
  against paired positive/negative log snippets and reports precision failures.
  Rules without fixtures should warn, not fail. This is the main gap between
  "lint" and trustworthy detection engineering.
- **Regex safety.** Bound evaluation: document and enforce a compiled-pattern
  length limit plus a timeout per rule match. Add a ReDoS regression test.

## P2

- **Stdin and follow mode.** Accept `-` as an input path and add `--follow` for
  tailing a growing file, reusing the streaming engine.
- **ATT&CK Navigator export.** `argus attack-matrix --format navigator` emitting a
  Navigator layer JSON with the covered techniques highlighted.
- **SIEM output.** Add `--format ecs` (Elastic Common Schema) and `--format csv`
  so alerts can be shipped to Elastic/Splunk without a shim.
- **Sigma import.** `argus rules import --sigma FILE` converting the subset of
  Sigma the engine supports, with a validation report and skipped-feature list.
- **PyPI release.** OIDC trusted publishing from the release workflow; switch
  README install lines to `pip install argus-detect`.

## P3

- Shell completions for `scan`, `rules` and `explain`.
- Docker demo compose: nginx + syslog volume + one-command attack replay.
- Add `CODE_OF_CONDUCT.md`.
- Coverage threshold in CI (`--cov-fail-under=85`).
