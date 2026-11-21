# LIMITATIONS

Honest list of what FortiAudit is tested on, and what it is not.
A limitation that is documented is a limitation that is managed.

## Tested environment

- FortiGate-VM64-KVM, FortiOS **8.0.1 build0245**, licence d'essai
  permanente gratuite (License Status: Valid, no expiration date).
- Serial-Number starting with FGVMEV, 1 CPU / 1994 MB RAM.
- Laboratory network: 192.168.0.0/24 (libvirt NAT network),
  Kali Linux test client, Fedora host.

## Licence limits (trial profile)

- **3 policies maximum** (2 used in the lab, 1 free), **3 interfaces**,
  **3 routes**. The laboratory configuration is therefore too small to
  test 25 rules on its own: the audit engine is tested mainly on
  hand-written fixtures (30 policies, duplicates, edge cases), while
  the real configuration is the production demo.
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

## What FortiAudit is not

- Not a firewall, not a SIEM, not a real-time attack detector.
- It audits a **static configuration at one point in time**.
  Continuous log analysis belongs to a SIEM such as Wazuh; the JSON
  report can be forwarded to one.
- The AI (`fortiaudit explain`) only explains a finding after
  anonymisation. It never computes the score.
