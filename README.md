# FortiAudit

Read-only FortiGate configuration backup, compliance audit and automatic
documentation — in Python.

FortiAudit never modifies the firewall. It reads a FortiGate
configuration file and produces three things:

- a **Git backup** of the configuration (`fortiaudit backup`),
- a **compliance audit** with a deterministic score from 0 to 100 %
  (`fortiaudit audit`),
- **technical documentation** generated automatically (`fortiaudit doc`).

An optional fourth command (`fortiaudit explain`) asks an AI to explain
one finding, after anonymisation. The AI never computes the score.

## Status

In active development (week 2 of 8). The audit engine currently covers
the first 10 rules (FA-001 to FA-010). The goal for v1.0.0 is 25 rules
based on the CIS FortiGate Benchmark and the ANSSI firewall guidelines,
with JSON, Markdown and HTML reports.

## Rules

Each rule has an identifier (FA-001, FA-002, …), a severity
(critical, high, medium, low), a source (CIS or ANSSI) and tests.
The score is weighted and deterministic: a rule that cannot be checked
on the trial licence is marked `NA`, never guessed. See
`rules/fortiaudit.yml`.

## Quickstart

```bash
git clone https://github.com/SALMA-ESSAOUD/fortiaudit.git
cd fortiaudit
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
fortiaudit audit tests/fixtures/good.conf
```

The `tests/fixtures/` directory contains hand-written configurations:
`good.conf` (correct, scores 100 %) and deliberately broken ones used
to test the audit engine. No real firewall configuration is ever
committed to this repository — real backups live in the private
`fortiaudit-backups` repository, masked before they are saved.

## Project layout

```text
fortiaudit/
├── src/fortiaudit/      # backup, parser, audit engine, reports
├── rules/               # audit rules (fortiaudit.yml)
├── tests/               # pytest tests and fixtures
├── docs/                # generated HLD / LLD documentation
├── demo/                # one-command demo (make demo)
├── LIMITATIONS.md       # honest list of what is (not) tested
└── README.md
```

## Feeding the report into a SIEM

The JSON report produced by `fortiaudit audit` is meant to be consumed
by other tools: it can be forwarded to a SIEM such as Wazuh, so a
configuration finding becomes a SIEM event with the same severity,
rule identifier and remediation text.

## Limitations

This project was built and tested with the free permanent trial licence
of FortiGate-VM (FortiOS 8.0.1): 3 policies, 3 interfaces, 3 routes,
no FortiGuard. See [LIMITATIONS.md](LIMITATIONS.md) for the exact list
of what is tested on a real FortiGate and what is tested on fixtures.

## Licence

MIT — see [LICENSE](LICENSE).
