<div align="center">

# FortiAudit

**Read-only FortiGate backup, compliance audit and documentation.**

[![Version](https://img.shields.io/github/v/tag/SALMA-ESSAOUD/fortiaudit?label=version)](https://github.com/SALMA-ESSAOUD/fortiaudit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-147%20passing-brightgreen.svg)](tests/)

[Quick Start](#quick-start) · [Features](#features) · [Rules](#rules) · [How it works](#how-it-works) · [AI assistant](#ai-assistant) · [Roadmap](#roadmap) · [Contributing](#contributing)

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

The demo runs on a hand-written example configuration (`demo.conf`: 6
interfaces, 30 policies) — **not** on the real lab firewall. Its score
(92.2 %) is a demo score, not the lab score (84.4 %, 88.5 % with the trial
profile).

```console
$ fortiaudit audit tests/fixtures/demo.conf
PASS    FA-001  Aucune politique accept avec source, destination et service tous ouverts
PASS    FA-002  Telnet et HTTP non autorisés sur les interfaces
PASS    FA-003  Chaque compte admin a des hôtes de confiance
PASS    FA-004  Politique de mots de passe activée, longueur minimale de 14 caractères
PASS    FA-005  SNMP v1 et v2c absents (préférer v3)
PASS    FA-006  NTP activé
PASS    FA-007  Journaux envoyés à un serveur distant
PASS    FA-008  Délai d'inactivité administrateur raisonnable
FAIL    FA-009  Politiques accept sans journalisation  ['29']
         → Activer la journalisation sur la politique accept : set logtraffic all.
PASS    FA-010  Politiques désactivées ou sans nom
PASS    FA-011  Redirection HTTP vers HTTPS pour l'administration
PASS    FA-012  Bannière de connexion activée
PASS    FA-013  Verrouillage après échecs de connexion
PASS    FA-014  Version TLS minimale pour l'administration
PASS    FA-015  Chiffrement fort activé
PASS    FA-016  SNMPv3 avec authentification et chiffrement
PASS    FA-017  Politiques en double
PASS    FA-018  Politique masquée par une politique plus large
FAIL    FA-019  Objets d'adresse jamais utilisés  ['NTP-SRV', 'OLD-Test-net']
         → Supprimer les objets d'adresse inutilisés (vérifier d'abord qu'ils ne servent ni à une VIP ni à une route).
FAIL    FA-020  Politiques accept avec profils de sécurité  ['3', '7', '9', '10', '11', '13', '16', '17', '20', '21', '29']
         → Appliquer au moins un profil de sécurité (IPS, antivirus, filtrage web, DNS ou contrôle d'applications) à chaque politique accept.
PASS    FA-021  Journalisation du refus implicite
PASS    FA-022  Accès d'administration interdit depuis le WAN
PASS    FA-023  Serveurs DNS configurés
PASS    FA-024  Mise à jour automatique planifiée
PASS    FA-025  Nombre limité de comptes super_admin
Score de conformité : 92.2 %
```

Every `FAIL` comes with a remediation — what to fix, in one line. And every
audit is recorded, so progress is visible:

```console
$ fortiaudit trend
2026-11-28T21:47:19  good.conf  100.0 %  (25/25)
2026-11-28T21:47:19  bad.conf  0.0 %  (0/25)
2026-11-28T21:47:19  rich.conf  51.7 %  (13/24)
2026-11-28T21:47:19  demo.conf  92.2 %  (22/25)
```

One command shows everything working:

```bash
make demo
```

It audits the four example configurations and generates the demo
documentation in `demo/docs/`. See [demo/README.md](demo/README.md) for the
3-minute walkthrough.

## Features

| Feature | What it means for you |
| ------- | --------------------- |
| 🔒 **Read-only, always** | FortiAudit never connects to the firewall and never modifies it. It only reads a configuration file you exported yourself. |
| 💾 **Git backup** | Every export is fingerprinted (SHA256) and committed to a private repository — only when something actually changed. |
| ⚖️ **Deterministic score** | 25 rules, weighted by severity. Same configuration, same score, every time. No guessing: a rule that cannot be checked is `NA` or `MANUAL`, never invented. |
| 🧪 **Proven by tests** | 147 pytest tests. The auditor scores 100 % on a correct configuration and 0 % on a deliberately broken one — before it ever touches a real firewall. |
| 📄 **Automatic documentation** | `fortiaudit doc` writes the technical document of the firewall (HLD / LLD) from its configuration alone: overview, tables, network diagram, audit results. |
| 🤖 **AI assistant** | `fortiaudit explain` asks a local model to explain a finding in plain words — after anonymisation, and only after the score is computed. |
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

Requirements: Python 3.12 or newer. Dependencies: PyYAML and Jinja2
(installed automatically). The AI assistant is optional and needs
[Ollama](#ai-assistant).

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
under each failure, and the weighted score. With `--profile trial`, rules
that depend on the trial licence (FortiGuard, strong encryption) are marked
`NA` instead of failing.

### Generate an audit report

```bash
fortiaudit report tests/fixtures/demo.conf --format html --output report.html
```

Formats: `md` (default), `html`, `csv`, `json`. `--severity` lists only
the rules of that severity; the displayed score stays global.

### Generate the documentation

```bash
fortiaudit doc tests/fixtures/demo.conf --out demo/docs
```

Writes `doc.md` and `doc.html`: overview (HLD), interfaces, routing,
policies, objects, administration, logging / SNMP / NTP, audit results and
the audited perimeter — plus a Mermaid network diagram generated from the
configuration. Everything passes through the secret masking before it is
written.

### Follow the score over time

```bash
fortiaudit trend
```

## AI assistant

`fortiaudit explain` asks a local model to explain a failed finding in
plain words. The AI never computes the score: it explains after the rules
have judged.

```bash
fortiaudit explain tests/fixtures/demo.conf --rule FA-019
```

Without `--rule`, it explains every failed finding. The output shows the
explanation, the concrete risk, and the suggested FortiOS commands —
always followed by "À vérifier dans la documentation", and never executed.

### A local model (Ollama)

Nothing leaves the machine: the default model is
[qwen2.5:3b](https://ollama.com/library/qwen2.5) (about 2 GB, runs on CPU,
good French, good at JSON), served by Ollama on
`http://localhost:11434/v1`. Install it on Fedora:

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:3b
ollama serve   # if the service is not running yet
```

The client speaks the OpenAI protocol, so another model or endpoint works
too — set `FORTIAUDIT_LLM_BASE_URL`, `FORTIAUDIT_LLM_MODEL` and (if needed)
`FORTIAUDIT_LLM_API_KEY`. If no model answers, `explain` refuses clearly
instead of inventing an answer.

### Anonymisation

Before anything is sent, every IP address becomes `IP_1`, `IP_2`… and
every object, host or admin name becomes `OBJ_1`, `HOST_1`, `ADMIN_1`….
The mapping stays local: it is only used to restore the real values on
display. The prompt contains only the rule id and the anonymised value.

### AI evaluation

The model is evaluated honestly on 10 findings
(`python3 tools/evaluate_explain.py`). Each answer is re-read and
classified by hand: correct, partially correct, or false. An invalid
answer (bad JSON) counts as false. Two local models were compared on
2026-12-14; the full answers and comments are in
`evaluation-ia-qwen2.5-3b.json` and `evaluation-ia-qwen2.5-7b.json`.

| Finding | Fixture | qwen2.5:3b | qwen2.5:7b |
| ------- | ------- | ----------- | ----------- |
| FA-001 | bad.conf | partially correct | correct |
| FA-002 | rich.conf | partially correct | partially correct |
| FA-004 | rich.conf | partially correct | false (invalid JSON) |
| FA-007 | bad.conf | model error (HTTP 500) | false (invalid JSON) |
| FA-009 | demo.conf | partially correct | correct |
| FA-013 | bad.conf | partially correct | partially correct |
| FA-016 | bad.conf | partially correct | partially correct |
| FA-019 | demo.conf | false (invalid JSON) | false (invalid JSON) |
| FA-020 | demo.conf | partially correct | false (invalid JSON) |
| FA-022 | rich.conf | partially correct | partially correct |

Summary: qwen2.5:3b — 0 correct, 8 partially correct, 1 false,
1 model error. qwen2.5:7b — 2 correct, 4 partially correct, 4 false.

The smaller model respects the JSON format and runs on modest
hardware, but explains vaguely and invents CLI syntax. The larger
model explains better and sometimes gives real FortiOS commands, but
breaks the required format 4 times out of 10. The default therefore
stays qwen2.5:3b. In both cases the guardrails are the same: the
rules decide the score, the AI only explains, and suggested commands
are always shown as "to verify in the documentation" and never
executed. A future improvement is a more tolerant JSON extraction,
then a new evaluation of the 7b model.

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
        │
        ├──► fortiaudit report ──► md / html / csv / json
        ├──► fortiaudit doc ──► HLD / LLD documentation + Mermaid diagram
        └──► fortiaudit explain ──► anonymised prompt ──► local LLM
                                     (explains only, never scores)
```

Rules live in `rules/fortiaudit.yml`, not in the code: adding a rule means
adding a description, not rewriting the engine.

## Rules

25 rules in v1.0.0, from the [CIS FortiGate 7.4.x Benchmark v1.0.1](https://www.cisecurity.org/benchmark/fortinet)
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
| FA-011 | HTTP to HTTPS redirect for administration | Medium | 3 | Best practice, linked to CIS 2.4.7 |
| FA-012 | Login banner enabled | Low | 1 | CIS 2.1.1 |
| FA-013 | Lockout after failed logins | High | 6 | CIS 2.2.2 |
| FA-014 | Minimum TLS version for administration | High | 6 | CIS 2.1.10 |
| FA-015 | Strong encryption enabled | High | 6 | CIS 2.1.9 · trial |
| FA-016 | SNMPv3 with authentication and encryption | Medium | 3 | CIS 2.3.1 |
| FA-017 | Duplicate policies | Low | 1 | ANSSI |
| FA-018 | Shadowed policies | Medium | 3 | ANSSI |
| FA-019 | Unused address objects | Low | 1 | ANSSI |
| FA-020 | Accept policies with security profiles | Medium | 3 | CIS 4.1.2, 4.2.2, 4.5.4 · trial |
| FA-021 | Implicit deny logging | Medium | 3 | ANSSI |
| FA-022 | No admin access from the WAN | Critical | 10 | CIS 1.3 |
| FA-023 | DNS servers configured | Low | 1 | CIS 1.1 |
| FA-024 | Automatic updates scheduled | Low | 1 | CIS 4.2.1 · trial |
| FA-025 | Limited number of super_admin accounts | Medium | 3 | Best practice |

### Scoring

Each rule has a weight by severity: critical 10, high 6, medium 3, low 1.
The score is `100 × passed weight / scored weight`, rounded to one decimal.
Rules marked `NA` (trial-licence limit) or `MANUAL` (needs a human check) are
excluded from the score — they are never counted as passed or failed.

## Project structure

```text
fortiaudit/
├── src/fortiaudit/
│   ├── cli.py          # command line: backup, parse, audit, trend, report, doc, explain
│   ├── backup.py       # masked-export check, SHA256, Git commit if changed
│   ├── parser.py       # FortiGate config text → structured dict
│   ├── models.py       # typed objects: Policy, Interface, Route, Admin
│   ├── audit.py        # rule registry, checks, weighted score
│   ├── report.py       # audit reports: md / html / csv / json
│   ├── doc/            # documentation generator (HLD / LLD, Mermaid, redact)
│   ├── ai/             # explain: anonymize, OpenAI-compatible LLM client, validate
│   └── templates/      # Jinja2 templates for the documentation
├── rules/
│   └── fortiaudit.yml  # the 25 rules: id, title, severity, reference, remediation
├── tests/
│   ├── test_parser.py  # 13 tests
│   ├── test_audit.py   # 62 tests, 2 per rule + score cases
│   ├── test_report.py  # 16 tests
│   ├── test_doc.py     # 22 tests, including the golden file
│   ├── test_ai.py      # 33 tests, including a fake local LLM server
│   └── fixtures/
│       ├── good.conf   # hand-written, correct: scores 100 %
│       ├── bad.conf    # hand-written, broken: scores 0 %
│       ├── rich.conf   # hand-written, mixed: scores 51.7 %
│       └── demo.conf   # generated, 6 interfaces, 30 policies: scores 92.2 %
├── demo/               # one-command demo (make demo)
├── tools/              # evaluate_explain.py, pre-commit hook, demo generator
├── .github/workflows/  # CI: pytest on every push
├── docs/               # generated documentation (HLD / LLD, local only)
├── LIMITATIONS.md      # honest list of what is (not) tested
└── README.md
```

## Tests

```bash
pip install -e ".[dev]"
pytest              # 147 passed
```

Every rule has two tests — one where it passes, one where it fails — plus
score cases (100 %, 0 %, and the worked example from the specification).
Tests run against hand-written fixtures only; no real firewall is needed.
The AI is tested against a fake local LLM server: no call ever leaves
the machine during tests.

## Roadmap

- [x] **v0.1** — Git backup of the configuration
- [x] **v0.2** — Parser and typed models, 13 tests
- [x] **v0.4** — Audit engine and score, 10 rules, 44 tests
- [x] **v0.5** — 25 rules, HTML reports, CSV export, 91 tests
- [x] **v0.7** — Automatic documentation (HLD / LLD) from the real configuration, 113 tests
- [x] **v1.0.0** — AI assistant (`explain`), security hardening, CI

## Contributing

Contributions are welcome — including new rules.

1. Fork the repository
2. Create your branch (`git checkout -b feature/my-rule`)
3. Add the rule to `rules/fortiaudit.yml` **with** its two tests and its
   fixtures (`tests/test_audit.py`, `tests/fixtures/`)
4. Make sure `pytest` passes (147 tests, plus yours)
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
  for the hand-written test fixtures in `tests/fixtures/`, and blocks
  `docs/` (the documentation of the real lab).
- A pre-commit hook (`tools/pre-commit`) runs
  [gitleaks](https://github.com/gitleaks/gitleaks) on staged changes and
  refuses the commit if a secret is detected. Install it with
  `cp tools/pre-commit .git/hooks/pre-commit` (gitleaks on Fedora:
  `sudo dnf install gitleaks`).
- The AI assistant anonymises everything before sending (see
  [AI assistant](#ai-assistant)): no IP address, hostname or object name
  ever leaves the machine.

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
