# LIMITATIONS

Honest list of what FortiAudit is tested on, and what it is not.
A limitation that is documented is a limitation that is managed.

## Tested environment

- FortiGate-VM64-KVM, FortiOS **8.0.1 build0245**, licence d'essai
  permanente gratuite (License Status: Valid, no expiration date).
- Serial-Number starting with FGVMEV, 1 CPU / 1994 MB RAM.
- Laboratory network: 192.168.122.0/24 (libvirt NAT network),
  Kali Linux test client, Fedora host.

## Licence limits (trial profile)

- **3 policies maximum, 3 interfaces, 3 routes** (all three policy
  slots are used in the lab). The laboratory configuration is
  therefore too small to test 25 rules on its own: the audit engine
  is tested mainly on hand-written fixtures (30 policies, duplicates,
  edge cases), while the real configuration is the production demo.
- **No FortiGuard**: IPS-DB 6.00741 (2015-12-01), AIAP-DB 0.00000.
  No rule judges IPS or antivirus signature freshness; with the
  `trial` profile these rules are `NA`.
- **Weak encryption only**: SSH/HTTPS with modern algorithms may fail;
  the fallback is the configuration export from the web interface.
- **1 CPU / 2 GB RAM**: no impact, the computation runs on the
  workstation, never on the firewall.
- **No FortiCare**: support is the official documentation and the
  Fortinet community.

## Benchmark version

- Rules FA-002 to FA-016 follow the **CIS FortiGate 7.4.x Benchmark
  v1.0.1**. No 8.0 version of the benchmark is cited in the project
  workbook at the time of writing; each rule records its exact CIS
  number and the versions tested / to be verified (8.0).
- Rules FA-001 and FA-022 follow the **ANSSI** firewall filtering
  guidelines; rules FA-017 to FA-019 follow the ANSSI cleaning guide.
- Framework: NIST SP 800-41 Rev. 1.

## Rules that need a human check

- **FA-014 is MANUAL on the real export**: the minimum TLS version
  is a FortiGate default value, absent from the export, so the program
  refuses to guess and asks for `show full-configuration`.
- **FA-019 does not distinguish factory objects**: it flags unused
  address objects delivered by FortiOS itself (EMS, FABRIC_DEVICE,
  G Suite, Microsoft Office 365, SSLVPN_TUNNEL_ADDR1, `none`,
  wildcard.dropbox.com) exactly like objects the administrator
  created and forgot.
- **Project thresholds are choices, not standards**: the maximum of
  2 `super_admin` accounts (FA-025), the lockout threshold of 3
  attempts (FA-013) and the 14-character minimum password length
  (FA-004) can be changed in `rules/fortiaudit.yml`.
- **Multi-VDOM configurations are not tested**: the lab uses a single
  VDOM (`root`). A configuration with several virtual domains parses,
  but the audit has never been run on one.

## Scores: demo vs lab

- The **demo score (92.2 %)** comes from the hand-written fixture
  `tests/fixtures/demo.conf` (6 interfaces, 30 policies). It is **not**
  the score of the real lab firewall: **84.4 %** (88.5 % with the
  trial profile). Never present one as the other.
- The documentation lists every interface found in the configuration,
  including the five FortiOS system interfaces (`naf.root`, `l2t.root`,
  `ssl.root`, `default-mesh`, `fortilink`) that the administrator
  never touches.

## AI assistant (`fortiaudit explain`)

- The AI only explains findings **after** the score is computed. It
  never influences the score.
- The default model (qwen2.5:3b via Ollama) runs locally, but its
  quality is not guaranteed: every suggested command must be checked
  in the documentation, and none is ever executed.
- The honest evaluation of the model on 10 findings is in the README
  ("AI evaluation"). The table is filled in after running
  `tools/evaluate_explain.py` on a machine with Ollama installed.
- Anonymisation covers IP addresses, object names, hostnames and admin
  accounts found in the configuration. It cannot hide what the rule
  itself reveals (for example, that a policy exists).

## What FortiAudit is not

- Not a firewall, not a SIEM, not a real-time attack detector.
- It audits a **static configuration at one point in time**.
  Continuous log analysis belongs to a SIEM such as Wazuh; the JSON
  report can be forwarded to one.
- The corrections it proposes are **never applied automatically**.
  Every change on the firewall is made by a human, in the GUI or
  the CLI, after reading the remediation.
- The CI workflow (GitHub Actions) runs on the first push; it has not
  been verified before publication.
