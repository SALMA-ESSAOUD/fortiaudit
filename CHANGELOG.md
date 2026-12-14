# Changelog

All notable changes to FortiAudit are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] - 2026-12-14

### Added
- `fortiaudit explain`: the AI assistant explains failed findings in plain
  words, after anonymisation (IPs become `IP_1`, object and host names
  become `OBJ_1`, `HOST_1`…), with a local model via Ollama
  (qwen2.5:3b by default, configurable with `FORTIAUDIT_LLM_*`).
  The JSON answer is validated before display; an invalid answer is
  rejected, and the command refuses clearly when no model answers.
  Suggested commands are always shown with "à vérifier dans la
  documentation" and are never executed.
- `tools/evaluate_explain.py`: honest evaluation of the AI on 10
  findings (correct / partially correct / false), results in JSON.
- Pre-commit hook with gitleaks (`tools/pre-commit`): refuses a commit
  if a secret is detected; fails loudly if gitleaks is missing.
- `demo/`: one-command demo (`make demo` — audits the 4 example
  configurations and generates the demo documentation) with a
  3-minute walkthrough in `demo/README.md`.
- GitHub Actions CI (`.github/workflows/tests.yml`): pytest on every
  push and pull request.
- This CHANGELOG.md.

### Changed
- README rewritten for v1.0.0: 25-rule table, real demo outputs,
  AI assistant and evaluation sections, roadmap completed.
- LIMITATIONS.md extended with the limits discovered during the
  project (multi-VDOM, FA-014 MANUAL, FA-019 factory objects,
  project thresholds, demo score vs lab score, AI limits).

## [0.7.0] - 2026-11-28

### Added
- `fortiaudit doc export.conf --out docs/`: automatic documentation
  (HLD / LLD) from the configuration alone — overview, tables,
  Mermaid network diagram generated from the real configuration,
  audited perimeter, audit results (Jinja2 templates).
- Golden-file test: the documentation generated from `good.conf` is
  compared word for word with a reviewed reference file.
- Secret masking (`redact`) applied to the generated documentation
  before it is written.
- Demo fixture `demo.conf` (6 interfaces, 30 policies, generated
  deterministically) and the published demo documentation
  (`examples/demo.md`, `examples/demo.html`, score 92.2 %).

### Changed
- 113 tests passing (91 + 22 new).

## [0.5.0] - 2026-11-27

### Added
- 15 new rules (FA-011 to FA-025): the audit now covers 25 rules
  (CIS and ANSSI references, weights, remediations).
- `fortiaudit report`: reports in Markdown, HTML (embedded CSS, no
  external dependency), CSV and JSON, with a `--severity` filter.
- Trial profile (`--profile trial`): licence-dependent rules
  (FA-015, FA-020, FA-024) become `NA`.
- Comparison note with another open-source tool (`COMPARAISON.md`).

### Fixed
- FA-018 (shadowed policy): a wider policy using `all` is now handled.
- FA-014: no value reported on PASS.

### Changed
- 91 tests passing (62 audit + 16 report + 13 parser).
- Real configuration: 84.4 % (88.5 % with the trial profile).

## [0.4.0] - 2026-11-24

### Added
- Audit engine and weighted score (`fortiaudit audit`): 10 rules
  FA-001 to FA-010, deterministic score, `NA` and `MANUAL` statuses.
- `fortiaudit trend`: score history in `~/.fortiaudit/scores.json`.
- One remediation text per rule, shown under each failure.
- Expert README (badges, real demo, rules table, roadmap).

### Changed
- 44 tests passing (31 audit + 13 parser).
- Real configuration: 52.6 % → 68.4 % → 92.3 % after fixing
  FA-002 (HTTP), FA-003 (trusthost), FA-004 (password length 14)
  and FA-008 (timeout 10).

## [0.2.0] - 2026-11-22

### Added
- Parser (`fortiaudit parse`): FortiGate configuration text becomes
  a structured dictionary (JSON output), with typed models
  (Policy, Interface, Route, Admin).
- 13 parser tests, including malformed-configuration cases.

## [0.1.0] - 2026-11-21

### Added
- `fortiaudit backup`: masked-export check (`#password_mask=1`),
  SHA256 fingerprint, Git commit to the private repository only
  when something changed (semi-automatic by design: the export
  itself stays manual).
- Public repository (code, tests, fixtures) and private repository
  (real masked backups), MIT licence.
