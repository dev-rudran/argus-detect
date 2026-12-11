# Changelog

All notable changes are documented here. The format follows Keep a Changelog,
and the project uses semantic versioning.

## Unreleased

### Added

- SARIF 2.1.0 report output (`--format sarif`), suitable for GitHub code
  scanning and other SARIF viewers, with deduplicated rule metadata, ATT&CK
  tags, stable fingerprints and bounded evidence locations.
- ARGUS-0038: detects a burst of four or more distinct reconnaissance
  commands (whoami, id, uname, ip/ifconfig, ps, netstat/ss, sudo -l,
  getent passwd, dpkg/rpm listing, or a direct /etc/passwd or /etc/group
  read) run by the same user within a minute, covering Discovery-tactic
  techniques (T1082, T1033, T1057, T1087, T1087.001) that had no prior rule.
- ARGUS-0039: detects writes to /etc/ld.so.preload and commands run with
  LD_PRELOAD set, the dynamic linker hijack used by userland rootkits
  (T1574, T1574.006).
- ARGUS-0040: detects writes to shell startup files (/etc/profile,
  /etc/profile.d, bashrc, bash_profile, zshrc) used for persistence
  (T1546, T1546.004).

## [0.1.0] - 2026-11-15

### Added

- Streaming detection engine for Linux logs with bounded, per-group
  correlation state.
- Parsers for OpenSSH auth logs, RFC 3164 and RFC 5424 syslog, JSON-lines and
  Linux auditd records, with automatic format detection and a forced-parser
  option.
- 36 bundled Sigma-inspired rules with severity, documented false positives
  and ATT&CK tags, covering 48 techniques across 12 tactics.
- Sliding-window thresholds, distinct-value thresholds and two-stage
  fail-then-success sequences.
- Rule loader, schema validation, semantic linting and ATT&CK coverage checks.
- `scan`, `rules list`, `rules show`, `rules lint`, `rules validate`,
  `explain`, `attack-matrix` and `version` commands.
- Console, JSON-lines, Markdown and standalone HTML reports, plus an HTML
  ATT&CK matrix.
- Suppression windows from the command line or a YAML file.
- `--since`, `--until`, severity filtering, evidence sampling, statistics and
  deterministic exit codes for CI.
- Benign and attack corpora with a reproducible incident scenario.
- Test suite covering parsers, matchers, conditions, correlation, reports,
  CLI behaviour and the packaged rule pack.
- MIT licence, security policy, contribution guide and CI workflow.

[0.1.0]: https://github.com/dev-rudran/argus-detect/releases/tag/v0.1.0
