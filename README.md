<div align="center">

# FortiAudit

**Read-only FortiGate backup, compliance audit and documentation.**

[![Version](https://img.shields.io/github/v/tag/SALMA-ESSAOUD/fortiaudit?label=version)](https://github.com/SALMA-ESSAOUD/fortiaudit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-44%20passing-brightgreen.svg)](tests/)

[Quick Start](#quick-start) · [Features](#features) · [Rules](#rules) · [How it works](#how-it-works) · [Roadmap](#roadmap) · [Contributing](#contributing)

</div>

---

## Why FortiAudit?

A firewall configuration drifts. A rule is added in a hurry, an old policy is
forgotten, a timeout is never set — and nobody notices until the audit, or
the incident. Checking a FortiGate by hand means reading thousands of lines
and hoping nothing was missed.

FortiAudit turns that check into a command. It reads a FortiGate
configuration file and answers one question, with proof: **is this firewall
compliant, and by how much?**

> The judge is the code, never the AI. The score is computed by deterministic
> rules — the AI only explains findings, after anonymisation, and never
> touches the score.

## Demo

```console
$ fortiaudit audit ../fortiaudit-backups/fgt-lab-2026-11-24.conf
PASS    FA-001  Aucune politique accept avec source, destination et service tous ouverts
PASS    FA-002  Telnet et HTTP non autorisés sur les interfaces
PASS    FA-003  Chaque compte admin a des hôtes de confiance
PASS    FA-004  Politique de mots de passe activée, longueur minimale de 14 caractères
PASS    FA-005  SNMP v1 et v2c absents (préférer v3)
PASS    FA-006  NTP activé
FAIL    FA-007  Journaux envoyés à un serveur distant  ['section log syslogd setting absente']
PASS    FA-008  Délai d'inactivité administrateur raisonnable
PASS    FA-009  Politiques accept sans journalisation
PASS    FA-010  Politiques désactivées ou sans nom
Score de conformité : 92.3 %
```

Every `FAIL` comes with a remediation — what to fix, in one line. And every
audit is recorded, so progress is visible:

```console
$ fortiaudit trend
2026-11-24T20:59:18  good.conf                100.0 %  (10/10)
2026-11-24T20:59:18  bad.conf                   0.0 %  (0/10)
2026-11-24T21:02:34  fgt-lab-2026-11-21.conf   52.6 %  (5/9)
2026-11-24T21:38:30  fgt-lab-2026-11-24.conf   68.4 %  (6/9)
2026-11-24T21:45:35  fgt-lab-2026-11-24.conf   92.3 %  (9/10)
```

## Features

| Feature | What it means for you |
| ------- | --------------------- |
| 🔒 **Read-only, always** | FortiAudit never connects to the firewall and never modifies it. It only reads a configuration file you exported yourself. |
| 💾 **Git backup** | Every export is fingerprinted (SHA256) and committed to a private repository — only when something actually changed. |
| ⚖️ **Deterministic score** | 10 rules, weighted by severity. Same configuration, same score, every time. No guessing: a rule that cannot be checked is `NA` or `MANUAL`, never invented. |
| 🧪 **Proven by tests** | 44 pytest tests. The auditor scores 100 % on a correct configuration and 0 % on a deliberately broken one — before it ever touches a real firewall. |
| 📈 **Score history** | `fortiaudit trend` shows every audit, so a fix is visible the day it lands. |
| 🔌 **SIEM-ready** | Findings carry a rule id, a severity and a remediation, ready to be forwarded to a SIEM such as Wazuh. |

## Quick Start

Get from zero to a first audit in under two minutes:

```bash
git clone https://github.com/SALMA-ESSAOUD/fortiaudit.git
cd fortiaudit
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
fortiaudit audit tests/fixtures/good.conf   # → Score de conformité : 100.0 %
```

Requirements: Python 3.12 or newer. No other dependency except PyYAML.

## Usage

### Back up a configuration

Export the configuration from the FortiGate GUI (masked, local PC, text
`.conf`), then hand the file to FortiAudit:

```bash
fortiaudit backup ~/Downloads/FGT-1_8-0_0245_202611242244.conf
# Sauvegardé : fgt-lab-2026-11-24.conf (sha256: 2b76416022918c3e6ca349867b3baf2f916e1a482dbd46041f34c4a6aa10771a)
```

The backup is refused if the export is not masked, and nothing is committed
if nothing changed.

### Parse a configuration

```bash
fortiaudit parse tests/fixtures/good.conf
```

Prints the configuration as structured JSON — the same structure the audit
engine, the documentation generator and the SIEM export all reuse.

### Audit a configuration

```bash
fortiaudit audit ../fortiaudit-backups/fgt-lab-2026-11-24.conf
```

Prints one line per rule (`PASS`, `FAIL`, `NA` or `MANUAL`), a remediation
under each failure, and the weighted score.

### Follow the score over time

```bash
fortiaudit trend
```

## How it works

```text
FortiGate GUI export (masked .conf)
        │
        ▼
fortiaudit backup ──► private Git repo (one commit per change, SHA256)
        │
        ▼
fortiaudit parse  ──► structured configuration (Python dict / JSON)
        │
        ▼
fortiaudit audit  ──► rules/fortiaudit.yml ──► PASS / FAIL / NA / MANUAL
        │                                        │
        ▼                                        ▼
   weighted score                         remediation for each FAIL
```

Rules live in `rules/fortiaudit.yml`, not in the code: adding a rule means
adding a description, not rewriting the engine.

## Rules

10 rules in v0.4.0, from the [CIS FortiGate 7.4.x Benchmark v1.0.1](https://www.cisecurity.org/benchmark/fortinet)
and the ANSSI firewall guidelines.

| ID | Rule | Severity | Weight | Source |
| -- | ---- | -------- | ------ | ------ |
| FA-001 | No accept policy with source, destination and service all open | Critical | 10 | ANSSI · CIS 3.2 |
| FA-002 | No Telnet or HTTP allowed on interfaces | High | 6 | CIS 2.4.5 |
| FA-003 | Every admin account has trusted hosts | High | 6 | CIS 2.4.2 |
| FA-004 | Password policy enabled, minimum length of 14 characters | Medium | 3 | CIS 2.2.1 |
| FA-005 | SNMP v1 and v2c absent (prefer v3) | Medium | 3 | CIS 2.3.1 |
| FA-006 | NTP enabled | Medium | 3 | CIS 2.1.4 |
| FA-007 | Logs sent to a remote server | Medium | 3 | CIS 7.2.1 |
| FA-008 | Reasonable admin idle timeout | Low | 1 | CIS 2.4.4 |
| FA-009 | Accept policies without logging | Medium | 3 | CIS 3.4 |
| FA-010 | Disabled or unnamed policies | Low | 1 | CIS 3.1 |

### Scoring

Each rule has a weight by severity: critical 10, high 6, medium 3, low 1.
The score is `100 × passed weight / scored weight`, rounded to one decimal.
Rules marked `NA` (trial-licence limit) or `MANUAL` (needs a human check) are
excluded from the score — they are never counted as passed or failed.

## Project structure

```text
fortiaudit/
├── src/fortiaudit/
│   ├── cli.py          # command line: backup, parse, audit, trend, doc, explain
│   ├── backup.py       # masked-export check, SHA256, Git commit if changed
│   ├── parser.py       # FortiGate config text → structured dict
│   ├── models.py       # typed objects: Policy, Interface, Route, Admin
│   └── audit.py        # rule registry, checks, weighted score
├── rules/
│   └── fortiaudit.yml  # the 10 rules: id, title, severity, reference, remediation
├── tests/
│   ├── test_parser.py  # 13 tests
│   ├── test_audit.py   # 31 tests, 2 per rule + score cases
│   └── fixtures/
│       ├── good.conf   # hand-written, correct: scores 100 %
│       └── bad.conf    # hand-written, broken: scores 0 %
├── docs/               # generated documentation (HLD / LLD)
├── demo/               # one-command demo
├── LIMITATIONS.md      # honest list of what is (not) tested
└── README.md
```

## Tests

```bash
pip install -e ".[dev]"
pytest              # 44 passed
```

Every rule has two tests — one where it passes, one where it fails — plus
score cases (100 %, 0 %, and the worked example from the specification).
Tests run against hand-written fixtures only; no real firewall is needed.

## Roadmap

- [x] **v0.1** — Git backup of the configuration
- [x] **v0.2** — Parser and typed models, 13 tests
- [x] **v0.4** — Audit engine and score, 10 rules, 44 tests
- [ ] **v0.5** — 25 rules, HTML reports, CSV export
- [ ] **v0.7** — Automatic documentation (HLD / LLD) from the real configuration
- [ ] **v1.0.0** — AI assistant (`explain`), security hardening, CI

## Contributing

Contributions are welcome — including new rules.

1. Fork the repository
2. Create your branch (`git checkout -b feature/my-rule`)
3. Add the rule to `rules/fortiaudit.yml` **with** its two tests and its
   fixtures (`tests/test_audit.py`, `tests/fixtures/`)
4. Make sure `pytest` passes (44 tests, plus yours)
5. Open a Pull Request

## Security

> [!IMPORTANT]
> This repository never contains a real firewall configuration.

- FortiAudit is **read-only**: it never connects to the firewall and never
  changes anything on it.
- Exports must be **masked** (`#password_mask=1`) — the backup command
  refuses any file that is not.
- Real backups live in the separate **private** repository
  `fortiaudit-backups`, one commit per change.
- The public `.gitignore` blocks `*.conf`, with a single explicit exception
  for the hand-written test fixtures in `tests/fixtures/`.

## Limitations

Built and tested on the free permanent trial licence of FortiGate-VM
(FortiOS 8.0.1): 3 policies, 3 interfaces, 3 routes, no FortiGuard.
Some checks are validated on fixtures rather than on a real device. See
[LIMITATIONS.md](LIMITATIONS.md) for the exact list.

## License

MIT — see [LICENSE](LICENSE).

## Author

**Salma Essaoud** — Information Security Engineering student, Faculty of
Sciences and Techniques Marrakech, Université Cadi Ayyad.
[LinkedIn](https://www.linkedin.com/in/salma-essaoud-7b8381267) ·
[GitHub](https://github.com/SALMA-ESSAOUD)
