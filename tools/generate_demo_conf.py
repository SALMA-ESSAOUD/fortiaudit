#!/usr/bin/env python3
"""Génère tests/fixtures/demo.conf : une configuration riche et
déterministe pour la documentation de démonstration (semaine 7).

6 interfaces, 13 objets d'adresse, 1 groupe, 30 politiques.
Le labo réel n'a que 3 interfaces et 3 politiques (licence
d'essai) : la documentation publiée vient de cette fixture,
pas de la VM.

Usage : python3 tools/generate_demo_conf.py [sortie.conf]
Sans argument, la configuration est écrite sur la sortie
standard. Aucun hasard, aucune date : le fichier généré est
toujours le même.
"""
import sys

INTERFACES = [
    # (nom, ip, masque, rôle, mode, accès d'administration)
    ("port1", "192.168.10.1", "255.255.255.0", "lan", "static",
     "ping https ssh"),
    ("port2", None, None, "wan", "dhcp", None),
    ("port3", "10.0.0.1", "255.255.255.0", "dmz", "static", "ping https"),
    ("port4", "172.16.0.1", "255.255.255.0", "lan", "static", "ping"),
    ("port5", "192.168.50.1", "255.255.255.0", "lan", "static", "ping"),
    ("port6", "192.168.99.1", "255.255.255.0", "lan", "static",
     "ping https ssh"),
]

ADRESSES = [
    # (nom, type, valeur)
    ("LAN-net", "subnet", "192.168.10.0 255.255.255.0"),
    ("DMZ-net", "subnet", "10.0.0.0 255.255.255.0"),
    ("GUEST-net", "subnet", "172.16.0.0 255.255.255.0"),
    ("IOT-net", "subnet", "192.168.50.0 255.255.255.0"),
    ("MGMT-net", "subnet", "192.168.99.0 255.255.255.0"),
    ("Web-SRV", "subnet", "10.0.0.10 255.255.255.255"),
    ("DB-SRV", "subnet", "10.0.0.20 255.255.255.255"),
    ("Mail-SRV", "subnet", "10.0.0.30 255.255.255.255"),
    ("DNS-SRV", "subnet", "10.0.0.53 255.255.255.255"),
    ("NTP-SRV", "subnet", "10.0.0.123 255.255.255.255"),
    ("VPN-Pool", "subnet", "10.8.0.0 255.255.255.0"),
    ("Backup-SRV", "subnet", "192.168.10.50 255.255.255.255"),
    # Objet jamais utilisé : FA-019 doit l'attraper.
    ("OLD-Test-net", "subnet", "192.168.77.0 255.255.255.0"),
]

GROUPES = [
    ("Serveurs-DMZ", ["Web-SRV", "DB-SRV", "Mail-SRV"]),
]

# (nom, srcintf, dstintf, srcaddr, dstaddr, service, action,
#  journalisation, profils)
POLITIQUES = [
    ("LAN-to-WAN-Web", "port1", "port2", "LAN-net", "all",
     "HTTPS HTTP", "accept", "all", ["ips-sensor", "av-profile"]),
    ("LAN-to-WAN-DNS", "port1", "port2", "LAN-net", "all",
     "DNS", "accept", "all", ["dnsfilter-profile"]),
    ("LAN-to-WAN-NTP", "port1", "port2", "LAN-net", "all",
     "NTP", "accept", "all", []),
    ("LAN-to-DMZ-Web", "port1", "port3", "LAN-net", "Web-SRV",
     "HTTPS", "accept", "all", ["ips-sensor", "webfilter-profile"]),
    ("LAN-to-DMZ-DB", "port1", "port3", "LAN-net", "DB-SRV",
     "MySQL", "accept", "all", ["ips-sensor"]),
    ("LAN-to-DMZ-Mail", "port1", "port3", "LAN-net", "Mail-SRV",
     "SMTP", "accept", "all", ["av-profile"]),
    ("LAN-to-DMZ-DNS", "port1", "port3", "LAN-net", "DNS-SRV",
     "DNS", "accept", "all", []),
    ("DMZ-to-WAN-Web", "port3", "port2", "DMZ-net", "all",
     "HTTPS HTTP", "accept", "all", ["ips-sensor"]),
    ("DMZ-to-WAN-DNS", "port3", "port2", "DMZ-net", "all",
     "DNS", "accept", "all", []),
    ("DMZ-to-WAN-NTP", "port3", "port2", "DMZ-net", "all",
     "NTP", "accept", "all", []),
    ("DMZ-to-LAN-Backup", "port3", "port1", "DB-SRV", "Backup-SRV",
     "ALL", "accept", "all", []),
    ("GUEST-to-WAN-Web", "port4", "port2", "GUEST-net", "all",
     "HTTPS HTTP", "accept", "all", ["webfilter-profile"]),
    ("GUEST-to-WAN-DNS", "port4", "port2", "GUEST-net", "all",
     "DNS", "accept", "all", []),
    ("GUEST-to-LAN-Deny", "port4", "port1", "GUEST-net", "LAN-net",
     "ALL", "deny", "all", []),
    ("GUEST-to-DMZ-Deny", "port4", "port3", "GUEST-net", "DMZ-net",
     "ALL", "deny", "all", []),
    ("IOT-to-WAN-NTP", "port5", "port2", "IOT-net", "all",
     "NTP", "accept", "all", []),
    ("IOT-to-WAN-DNS", "port5", "port2", "IOT-net", "all",
     "DNS", "accept", "all", []),
    ("IOT-to-LAN-Deny", "port5", "port1", "IOT-net", "LAN-net",
     "ALL", "deny", "all", []),
    ("IOT-to-DMZ-Deny", "port5", "port3", "IOT-net", "DMZ-net",
     "ALL", "deny", "all", []),
    ("MGMT-to-LAN-Admin", "port6", "port1", "MGMT-net", "LAN-net",
     "HTTPS SSH", "accept", "all", []),
    ("MGMT-to-DMZ-Admin", "port6", "port3", "MGMT-net", "Serveurs-DMZ",
     "HTTPS SSH", "accept", "all", []),
    ("MGMT-to-WAN-Deny", "port6", "port2", "MGMT-net", "all",
     "ALL", "deny", "all", []),
    ("VPN-to-LAN", "port2", "port1", "VPN-Pool", "LAN-net",
     "ALL", "accept", "all", ["ips-sensor"]),
    ("VPN-to-DMZ", "port2", "port3", "VPN-Pool", "Serveurs-DMZ",
     "HTTPS", "accept", "all", ["ips-sensor"]),
    ("WAN-to-DMZ-Web", "port2", "port3", "all", "Web-SRV",
     "HTTPS", "accept", "all",
     ["ips-sensor", "webfilter-profile", "av-profile"]),
    ("WAN-to-DMZ-Mail", "port2", "port3", "all", "Mail-SRV",
     "SMTP", "accept", "all", ["av-profile"]),
    ("WAN-to-LAN-Deny", "port2", "port1", "all", "LAN-net",
     "ALL", "deny", "all", []),
    ("WAN-to-DMZ-DB-Deny", "port2", "port3", "all", "DB-SRV",
     "ALL", "deny", "all", []),
    ("LAN-to-WAN-PING", "port1", "port2", "LAN-net", "all",
     "PING", "accept", "disable", []),
    ("DMZ-to-WAN-SMTP", "port3", "port2", "Mail-SRV", "all",
     "SMTP", "accept", "all", ["av-profile"]),
]


def generer():
    """La configuration complète, en texte."""
    lignes = [
        "#config-version=FGVMK6-8.0.1-FW-build0245",
        "# demo.conf — fixture riche pour la documentation de",
        "# démonstration (semaine 7) : 6 interfaces, 30 politiques.",
        "# Générée par tools/generate_demo_conf.py (déterministe).",
        "# Les mots de passe ci-dessous sont des exemples fictifs",
        "# au format ENC, repris de l'exemple du CIS.",
        "config system interface",
    ]
    for nom, ip, masque, role, mode, acces in INTERFACES:
        lignes.append(f"    edit {nom}")
        if mode == "dhcp":
            lignes.append("        set mode dhcp")
        else:
            lignes.append(f"        set ip {ip} {masque}")
        lignes.append(f"        set role {role}")
        if acces:
            lignes.append(f"        set allowaccess {acces}")
        lignes.append("    next")
    lignes.append("end")
    lignes.append("config firewall address")
    for nom, type_, valeur in ADRESSES:
        lignes.append(f"    edit {nom}")
        lignes.append(f"        set {type_} {valeur}")
        lignes.append("    next")
    lignes.append("end")
    lignes.append("config firewall addrgrp")
    for nom, membres in GROUPES:
        lignes.append(f"    edit {nom}")
        lignes.append(f"        set member {' '.join(membres)}")
        lignes.append("    next")
    lignes.append("end")
    lignes.append("config system admin")
    for nom, profil in (("admin", "super_admin"),
                        ("secours", "super_admin"),
                        ("lecture", "prof_admin")):
        lignes.append(f"    edit {nom}")
        lignes.append("        set trusthost1 192.168.99.0 255.255.255.0")
        lignes.append(f"        set accprofile {profil}")
        lignes.append("    next")
    lignes.append("end")
    lignes += [
        "config system password-policy",
        "    set status enable",
        "    set minimum-length 14",
        "end",
        "config system snmp sysinfo",
        "    set status enable",
        "end",
        "config system snmp user",
        '    edit "snmp_demo"',
        "        set security-level auth-priv",
        "        set auth-proto sha256",
        "        set auth-pwd ENC xxxxxx",
        "        set priv-proto aes256",
        "        set priv-pwd ENC xxxxxx",
        "    next",
        "end",
        "config system dns",
        "    set primary 1.1.1.1",
        "    set secondary 8.8.8.8",
        "end",
        "config system ntp",
        "    set ntpsync enable",
        "    set server 10.0.0.123",
        "end",
        "config log syslogd setting",
        "    set status enable",
        "    set server 192.168.10.100",
        "end",
        "config log setting",
        "    set fwpolicy-implicit-log enable",
        "end",
        "config system autoupdate schedule",
        "    set status enable",
        "    set frequency automatic",
        "end",
        "config system global",
        "    set hostname FGT-DEMO",
        "    set admintimeout 10",
        "    set pre-login-banner enable",
        "    set admin-lockout-threshold 3",
        "    set admin-lockout-duration 900",
        "    set admin-https-ssl-versions tlsv1-3",
        "    set strong-crypto enable",
        "    set admin-https-redirect enable",
        "end",
        "config router static",
        "    edit 1",
        "        set dst 0.0.0.0 0.0.0.0",
        "        set device port2",
        "        set gateway 203.0.113.1",
        "    next",
        "    edit 2",
        "        set dst 192.168.200.0 255.255.255.0",
        "        set device port1",
        "        set gateway 192.168.10.254",
        "    next",
        "end",
        "config firewall policy",
    ]
    for i, (nom, src, dst, srcaddr, dstaddr, service, action,
            journal, profils) in enumerate(POLITIQUES, 1):
        lignes.append(f"    edit {i}")
        lignes.append(f"        set name {nom}")
        lignes.append(f"        set srcintf {src}")
        lignes.append(f"        set dstintf {dst}")
        lignes.append(f"        set srcaddr {srcaddr}")
        lignes.append(f"        set dstaddr {dstaddr}")
        lignes.append(f"        set service {service}")
        lignes.append(f"        set action {action}")
        lignes.append("        set schedule always")
        lignes.append(f"        set logtraffic {journal}")
        lignes.append("        set nat enable")
        for champ in profils:
            lignes.append(f"        set {champ} default")
        lignes.append("    next")
    lignes.append("end")
    return "\n".join(lignes) + "\n"


def main():
    texte = generer()
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", encoding="utf-8") as f:
            f.write(texte)
    else:
        sys.stdout.write(texte)
    return 0


if __name__ == "__main__":
    sys.exit(main())
