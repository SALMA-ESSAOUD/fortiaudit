"""Tests du moteur d'audit (semaine 5).

Deux tests par règle (un cas PASS, un cas FAIL) avec de petites
configurations écrites en ligne, plus les tests sur les fixtures
good.conf (100 %) et bad.conf (0 %), le calcul du score, le profil
trial et les commandes audit et trend.

On lance avec : pytest
depuis la racine du projet (le dossier qui contient pyproject.toml).
Les chemins des fixtures sont calculés depuis ce fichier, donc les
tests passent quel que soit le dossier d'où on lance pytest.
"""
import json
from pathlib import Path

import pytest

from fortiaudit.audit import CHECKS, Result, load_rules, run, score
from fortiaudit.cli import main
from fortiaudit.parser import parse

ICI = Path(__file__).parent
GOOD = ICI / "fixtures" / "good.conf"
BAD = ICI / "fixtures" / "bad.conf"
RULES = ICI.parent / "rules" / "fortiaudit.yml"


def _cfg(texte):
    """Analyse une petite configuration écrite en ligne."""
    return parse(texte)


def _fixture(nom):
    """Une fixture, déjà analysée."""
    with open(ICI / "fixtures" / nom, encoding="utf-8") as f:
        return parse(f.read())


# ---------------------------------------------------------------- FA-001

def test_fa001_passe():
    cfg = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set srcaddr LAN-net\n"
        "        set dstaddr all\n"
        "        set service HTTPS DNS\n"
        "        set action accept\n"
        "    next\n"
        "    edit 2\n"
        "        set name TOUT-REFUSE\n"
        "        set srcaddr all\n"
        "        set dstaddr all\n"
        "        set service ALL\n"
        "        set action deny\n"
        "    next\n"
        "end\n"
    )
    # La politique 2 est tout vers tout, mais en deny : ce n'est pas
    # une porte ouverte, donc elle ne doit pas échouer.
    assert CHECKS["any_any_policy"](cfg) == ("PASS", [])


def test_fa001_echoue():
    cfg = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set srcaddr all\n"
        "        set dstaddr all\n"
        "        set service ALL\n"
        "        set action accept\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["any_any_policy"](cfg) == ("FAIL", ["1"])


# ---------------------------------------------------------------- FA-002

def test_fa002_passe():
    cfg = _cfg(
        "config system interface\n"
        "    edit port1\n"
        "        set allowaccess ping https ssh\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["no_cleartext_access"](cfg) == ("PASS", [])


def test_fa002_echoue():
    cfg = _cfg(
        "config system interface\n"
        "    edit port1\n"
        "        set allowaccess ping http telnet\n"
        "    next\n"
        "    edit port2\n"
        "        set allowaccess ping\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["no_cleartext_access"](cfg) == ("FAIL", ["port1"])


# ---------------------------------------------------------------- FA-003

def test_fa003_passe():
    cfg = _cfg(
        "config system admin\n"
        "    edit admin\n"
        "        set trusthost1 192.168.122.0 255.255.255.0\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["admin_trusthost"](cfg) == ("PASS", [])


def test_fa003_echoue():
    cfg = _cfg(
        "config system admin\n"
        "    edit admin\n"
        "        set accprofile super_admin\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["admin_trusthost"](cfg) == ("FAIL", ["admin"])


# ---------------------------------------------------------------- FA-004

def test_fa004_passe():
    cfg = _cfg(
        "config system password-policy\n"
        "    set status enable\n"
        "    set minimum-length 14\n"
        "end\n"
    )
    assert CHECKS["password_policy"](cfg) == ("PASS", [])


def test_fa004_echoue():
    cfg = _cfg(
        "config system password-policy\n"
        "    set status disable\n"
        "    set minimum-length 8\n"
        "end\n"
    )
    statut, problemes = CHECKS["password_policy"](cfg)
    assert statut == "FAIL"
    # Les deux problèmes sont décrits : statut et longueur.
    assert len(problemes) == 2
    # Sans la section du tout, c'est aussi un échec.
    assert CHECKS["password_policy"](_cfg(""))[0] == "FAIL"


# ---------------------------------------------------------------- FA-005

def test_fa005_passe():
    # Aucune communauté v1/v2c : seul SNMPv3 est utilisé.
    cfg = _cfg(
        "config system snmp sysinfo\n"
        "    set status enable\n"
        "end\n"
    )
    assert CHECKS["no_snmp_v1_v2c"](cfg) == ("PASS", [])


def test_fa005_echoue():
    cfg = _cfg(
        "config system snmp community\n"
        "    edit public\n"
        "        set status enable\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["no_snmp_v1_v2c"](cfg) == ("FAIL", ["public"])


# ---------------------------------------------------------------- FA-006

def test_fa006_passe():
    cfg = _cfg(
        "config system ntp\n"
        "    set ntpsync enable\n"
        "end\n"
    )
    assert CHECKS["ntp_enabled"](cfg) == ("PASS", [])


def test_fa006_echoue():
    cfg = _cfg(
        "config system ntp\n"
        "    set ntpsync disable\n"
        "end\n"
    )
    assert CHECKS["ntp_enabled"](cfg) == ("FAIL", [])
    # Valeur absente : on ne devine pas, c'est à vérifier à la main.
    assert CHECKS["ntp_enabled"](_cfg("")) == (
        "MANUAL", ["valeur absente : utilise show full-configuration"])


# ---------------------------------------------------------------- FA-007

def test_fa007_passe():
    cfg = _cfg(
        "config log syslogd setting\n"
        "    set status enable\n"
        "    set server 192.168.122.10\n"
        "end\n"
    )
    assert CHECKS["syslog_remote"](cfg) == ("PASS", [])


def test_fa007_echoue():
    cfg = _cfg(
        "config log syslogd setting\n"
        "    set status disable\n"
        "    set server 192.168.122.10\n"
        "end\n"
    )
    assert CHECKS["syslog_remote"](cfg)[0] == "FAIL"
    # Sans la section du tout, c'est aussi un échec.
    assert CHECKS["syslog_remote"](_cfg(""))[0] == "FAIL"


# ---------------------------------------------------------------- FA-008

def test_fa008_passe():
    cfg = _cfg(
        "config system global\n"
        "    set admintimeout 5\n"
        "end\n"
    )
    assert CHECKS["admin_timeout"](cfg) == ("PASS", [])


def test_fa008_echoue():
    cfg = _cfg(
        "config system global\n"
        "    set admintimeout 30\n"
        "end\n"
    )
    assert CHECKS["admin_timeout"](cfg) == ("FAIL", ["30"])
    # Valeur absente : on ne devine pas, c'est à vérifier à la main.
    assert CHECKS["admin_timeout"](_cfg("")) == (
        "MANUAL", ["valeur absente : utilise show full-configuration"])
    # Valeur non numérique : échec aussi.
    cfg2 = _cfg(
        "config system global\n"
        "    set admintimeout abc\n"
        "end\n"
    )
    assert CHECKS["admin_timeout"](cfg2)[0] == "FAIL"


# ---------------------------------------------------------------- FA-009

def test_fa009_passe():
    cfg = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set action accept\n"
        "        set logtraffic all\n"
        "    next\n"
        "    edit 2\n"
        "        set name REFUSEE\n"
        "        set action deny\n"
        "    next\n"
        "end\n"
    )
    # La politique 2 est en deny sans journal : elle n'est pas
    # vérifiée, seules les accept le sont.
    assert CHECKS["policies_logged"](cfg) == ("PASS", [])


def test_fa009_echoue():
    cfg = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set action accept\n"
        "        set logtraffic disable\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["policies_logged"](cfg) == ("FAIL", ["1"])
    # Une politique accept sans ligne logtraffic du tout échoue aussi.
    cfg2 = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set action accept\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["policies_logged"](cfg2) == ("FAIL", ["1"])


# ---------------------------------------------------------------- FA-010

def test_fa010_passe():
    cfg = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set action accept\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["policies_named_enabled"](cfg) == ("PASS", [])


def test_fa010_echoue():
    cfg = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set action accept\n"
        "    next\n"
        "    edit 2\n"
        "        set action deny\n"
        "        set status disable\n"
        "    next\n"
        "end\n"
    )
    # La politique 2 n'a pas de nom et elle est désactivée.
    assert CHECKS["policies_named_enabled"](cfg) == ("FAIL", ["2"])
    # Une politique nommée mais désactivée échoue aussi.
    cfg2 = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name ANCIENNE\n"
        "        set status disable\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["policies_named_enabled"](cfg2) == ("FAIL", ["1"])


# ---------------------------------------------------------------- FA-011

def test_fa011_passe():
    cfg = _cfg(
        "config system global\n"
        "    set admin-https-redirect enable\n"
        "end\n"
    )
    assert CHECKS["http_https_redirect"](cfg) == ("PASS", [])


def test_fa011_echoue():
    cfg = _cfg(
        "config system global\n"
        "    set admin-https-redirect disable\n"
        "end\n"
    )
    assert CHECKS["http_https_redirect"](cfg) == ("FAIL", [])
    # Valeur absente : on ne devine pas, c'est à vérifier à la main.
    assert CHECKS["http_https_redirect"](_cfg("")) == (
        "MANUAL", ["valeur absente : utilise show full-configuration"])


# ---------------------------------------------------------------- FA-012

def test_fa012_passe():
    cfg = _cfg(
        "config system global\n"
        "    set pre-login-banner enable\n"
        "end\n"
    )
    assert CHECKS["login_banner"](cfg) == ("PASS", [])


def test_fa012_echoue():
    cfg = _cfg(
        "config system global\n"
        "    set pre-login-banner disable\n"
        "end\n"
    )
    assert CHECKS["login_banner"](cfg) == ("FAIL", [])
    assert CHECKS["login_banner"](_cfg("")) == (
        "MANUAL", ["valeur absente : utilise show full-configuration"])


# ---------------------------------------------------------------- FA-013

def test_fa013_passe():
    cfg = _cfg(
        "config system global\n"
        "    set admin-lockout-threshold 3\n"
        "    set admin-lockout-duration 900\n"
        "end\n"
    )
    assert CHECKS["admin_lockout"](cfg) == ("PASS", [])


def test_fa013_echoue():
    cfg = _cfg(
        "config system global\n"
        "    set admin-lockout-threshold 10\n"
        "    set admin-lockout-duration 60\n"
        "end\n"
    )
    statut, problemes = CHECKS["admin_lockout"](cfg)
    assert statut == "FAIL"
    # Seul le seuil est en cause : 60 secondes, c'est dans la limite.
    assert problemes == ["seuil : 10 (attendu : 3 ou moins)"]
    # Une durée trop longue échoue aussi.
    cfg2 = _cfg(
        "config system global\n"
        "    set admin-lockout-threshold 3\n"
        "    set admin-lockout-duration 3600\n"
        "end\n"
    )
    assert CHECKS["admin_lockout"](cfg2) == (
        "FAIL", ["durée : 3600 (attendu : 900 ou moins)"])
    # Valeur absente : on ne devine pas.
    assert CHECKS["admin_lockout"](_cfg(""))[0] == "MANUAL"


# ---------------------------------------------------------------- FA-014

def test_fa014_passe():
    cfg = _cfg(
        "config system global\n"
        "    set admin-https-ssl-versions tlsv1-3\n"
        "end\n"
    )
    assert CHECKS["min_tls_version"](cfg) == ("PASS", [])


def test_fa014_echoue():
    cfg = _cfg(
        "config system global\n"
        "    set admin-https-ssl-versions tlsv1-1 tlsv1-2 tlsv1-3\n"
        "end\n"
    )
    assert CHECKS["min_tls_version"](cfg) == (
        "FAIL", ["tlsv1-1", "tlsv1-2", "tlsv1-3"])
    # Paramètre absent : MANUAL, on décidera sur le vrai export.
    assert CHECKS["min_tls_version"](_cfg("")) == (
        "MANUAL", ["valeur absente : utilise show full-configuration"])


# ---------------------------------------------------------------- FA-015

def test_fa015_passe():
    cfg = _cfg(
        "config system global\n"
        "    set strong-crypto enable\n"
        "end\n"
    )
    assert CHECKS["strong_crypto"](cfg) == ("PASS", [])


def test_fa015_echoue():
    cfg = _cfg(
        "config system global\n"
        "    set strong-crypto disable\n"
        "end\n"
    )
    assert CHECKS["strong_crypto"](cfg) == ("FAIL", [])
    assert CHECKS["strong_crypto"](_cfg("")) == (
        "MANUAL", ["valeur absente : utilise show full-configuration"])


# ---------------------------------------------------------------- FA-016

def test_fa016_passe():
    cfg = _cfg(
        "config system snmp user\n"
        '    edit "snmp_exemple"\n'
        "        set security-level auth-priv\n"
        "        set auth-proto sha256\n"
        "        set priv-proto aes256\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["snmpv3_auth_priv"](cfg) == ("PASS", [])


def test_fa016_echoue():
    # Aucun utilisateur SNMPv3 du tout.
    assert CHECKS["snmpv3_auth_priv"](_cfg("")) == (
        "FAIL", ["aucun utilisateur SNMPv3"])
    # Un utilisateur en auth-priv mais avec MD5 et DES : trop faible.
    cfg = _cfg(
        "config system snmp user\n"
        '    edit "faible"\n'
        "        set security-level auth-priv\n"
        "        set auth-proto md5\n"
        "        set priv-proto des\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["snmpv3_auth_priv"](cfg) == ("FAIL", ["faible"])
    # Un utilisateur sans authentification ni chiffrement.
    cfg2 = _cfg(
        "config system snmp user\n"
        '    edit "ouvert"\n'
        "        set security-level no-auth-no-priv\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["snmpv3_auth_priv"](cfg2) == ("FAIL", ["ouvert"])


# ---------------------------------------------------------------- FA-017

def _deux_politiques_differentes():
    return _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set srcintf port1\n"
        "        set dstintf port2\n"
        "        set srcaddr LAN-net\n"
        "        set dstaddr all\n"
        "        set service HTTPS DNS\n"
        "        set action accept\n"
        "        set schedule always\n"
        "    next\n"
        "    edit 2\n"
        "        set name LAN-to-WAN-PING\n"
        "        set srcintf port1\n"
        "        set dstintf port2\n"
        "        set srcaddr LAN-net\n"
        "        set dstaddr all\n"
        "        set service PING\n"
        "        set action accept\n"
        "        set schedule always\n"
        "    next\n"
        "end\n"
    )


def test_fa017_passe():
    # Deux politiques différentes (services différents) : pas de doublon.
    assert CHECKS["duplicate_policies"](_deux_politiques_differentes()) == (
        "PASS", [])


def test_fa017_echoue():
    cfg = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name PREMIERE\n"
        "        set srcintf port1\n"
        "        set dstintf port2\n"
        "        set srcaddr LAN-net\n"
        "        set dstaddr all\n"
        "        set service PING\n"
        "        set action accept\n"
        "        set schedule always\n"
        "    next\n"
        "    edit 2\n"
        "        set name COPIE\n"
        "        set srcintf port1\n"
        "        set dstintf port2\n"
        "        set srcaddr LAN-net\n"
        "        set dstaddr all\n"
        "        set service PING\n"
        "        set action accept\n"
        "        set schedule always\n"
        "    next\n"
        "end\n"
    )
    # Les deux politiques sont identiques (le nom ne compte pas).
    assert CHECKS["duplicate_policies"](cfg) == ("FAIL", ["1", "2"])


# ---------------------------------------------------------------- FA-018

def test_fa018_passe():
    # La politique 1 (HTTPS DNS) ne couvre pas la politique 2 (PING).
    assert CHECKS["shadowed_policies"](_deux_politiques_differentes()) == (
        "PASS", [])


def test_fa018_echoue():
    cfg = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name TOUT\n"
        "        set srcintf port1\n"
        "        set dstintf port2\n"
        "        set srcaddr all\n"
        "        set dstaddr all\n"
        "        set service ALL\n"
        "        set action accept\n"
        "        set schedule always\n"
        "    next\n"
        "    edit 2\n"
        "        set name PING-SEUL\n"
        "        set srcintf port1\n"
        "        set dstintf port2\n"
        "        set srcaddr LAN-net\n"
        "        set dstaddr all\n"
        "        set service PING\n"
        "        set action accept\n"
        "        set schedule always\n"
        "    next\n"
        "end\n"
    )
    # La politique 2 n'est jamais atteinte : la 1 couvre tout son trafic.
    assert CHECKS["shadowed_policies"](cfg) == ("FAIL", ["2"])
    # Une politique désactivée n'est pas comptée comme masquée.
    cfg2 = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name TOUT\n"
        "        set srcintf port1\n"
        "        set dstintf port2\n"
        "        set srcaddr all\n"
        "        set dstaddr all\n"
        "        set service ALL\n"
        "        set action accept\n"
        "        set schedule always\n"
        "    next\n"
        "    edit 2\n"
        "        set name ETEINTE\n"
        "        set srcintf port1\n"
        "        set dstintf port2\n"
        "        set srcaddr LAN-net\n"
        "        set dstaddr all\n"
        "        set service PING\n"
        "        set action accept\n"
        "        set schedule always\n"
        "        set status disable\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["shadowed_policies"](cfg2) == ("PASS", [])


# ---------------------------------------------------------------- FA-019

def test_fa019_passe():
    cfg = _cfg(
        "config firewall address\n"
        "    edit LAN-net\n"
        "        set subnet 192.168.122.0 255.255.255.0\n"
        "    next\n"
        "end\n"
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set srcaddr LAN-net\n"
        "        set dstaddr all\n"
        "        set service HTTPS\n"
        "        set action accept\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["unused_address_objects"](cfg) == ("PASS", [])


def test_fa019_echoue():
    cfg = _cfg(
        "config firewall address\n"
        "    edit LAN-net\n"
        "        set subnet 192.168.122.0 255.255.255.0\n"
        "    next\n"
        "    edit UNUSED-net\n"
        "        set subnet 10.99.99.0 255.255.255.0\n"
        "    next\n"
        "end\n"
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set srcaddr LAN-net\n"
        "        set dstaddr all\n"
        "        set service HTTPS\n"
        "        set action accept\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["unused_address_objects"](cfg) == ("FAIL", ["UNUSED-net"])
    # Un objet membre d'un groupe utilisé compte comme utilisé.
    cfg2 = _cfg(
        "config firewall address\n"
        "    edit SERVEUR\n"
        "        set subnet 192.168.122.10 255.255.255.255\n"
        "    next\n"
        "end\n"
        "config firewall addrgrp\n"
        "    edit SERVEURS\n"
        "        set member SERVEUR\n"
        "    next\n"
        "end\n"
        "config firewall policy\n"
        "    edit 1\n"
        "        set name VERS-SERVEURS\n"
        "        set srcaddr all\n"
        "        set dstaddr SERVEURS\n"
        "        set service HTTPS\n"
        "        set action accept\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["unused_address_objects"](cfg2) == ("PASS", [])


# ---------------------------------------------------------------- FA-020

def test_fa020_passe():
    cfg = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set action accept\n"
        "        set ips-sensor default\n"
        "    next\n"
        "    edit 2\n"
        "        set name REFUSEE\n"
        "        set action deny\n"
        "    next\n"
        "end\n"
    )
    # La politique 2 est en deny sans profil : elle n'est pas vérifiée.
    assert CHECKS["accept_policies_with_security_profiles"](cfg) == (
        "PASS", [])


def test_fa020_echoue():
    cfg = _cfg(
        "config firewall policy\n"
        "    edit 1\n"
        "        set name LAN-to-WAN\n"
        "        set action accept\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["accept_policies_with_security_profiles"](cfg) == (
        "FAIL", ["1"])


# ---------------------------------------------------------------- FA-021

def test_fa021_passe():
    cfg = _cfg(
        "config log setting\n"
        "    set fwpolicy-implicit-log enable\n"
        "end\n"
    )
    assert CHECKS["implicit_deny_logged"](cfg) == ("PASS", [])


def test_fa021_echoue():
    cfg = _cfg(
        "config log setting\n"
        "    set fwpolicy-implicit-log disable\n"
        "end\n"
    )
    assert CHECKS["implicit_deny_logged"](cfg) == ("FAIL", [])
    assert CHECKS["implicit_deny_logged"](_cfg("")) == (
        "MANUAL", ["valeur absente : utilise show full-configuration"])


# ---------------------------------------------------------------- FA-022

def test_fa022_passe():
    cfg = _cfg(
        "config system interface\n"
        "    edit port2\n"
        "        set mode dhcp\n"
        "        set role wan\n"
        "    next\n"
        "end\n"
    )
    # Le WAN n'a aucun accès d'administration.
    assert CHECKS["no_admin_from_wan"](cfg) == ("PASS", [])


def test_fa022_echoue():
    cfg = _cfg(
        "config system interface\n"
        "    edit port1\n"
        "        set allowaccess ping https ssh\n"
        "        set role lan\n"
        "    next\n"
        "    edit port2\n"
        "        set allowaccess ping https\n"
        "        set role wan\n"
        "    next\n"
        "end\n"
    )
    # Seule l'interface WAN compte : port1 (LAN) n'est pas en cause.
    assert CHECKS["no_admin_from_wan"](cfg) == ("FAIL", ["port2"])
    # Sans interface avec le rôle wan, on ne peut pas identifier le WAN.
    assert CHECKS["no_admin_from_wan"](_cfg("")) == (
        "MANUAL", ["aucune interface avec le rôle wan"])


# ---------------------------------------------------------------- FA-023

def test_fa023_passe():
    cfg = _cfg(
        "config system dns\n"
        "    set primary 8.8.8.8\n"
        "    set secondary 8.8.4.4\n"
        "end\n"
    )
    assert CHECKS["dns_configured"](cfg) == ("PASS", [])


def test_fa023_echoue():
    # Section présente mais sans serveur primaire.
    cfg = _cfg(
        "config system dns\n"
        "end\n"
    )
    assert CHECKS["dns_configured"](cfg) == (
        "FAIL", ["aucun serveur DNS primaire configuré"])
    # Section absente : on ne sait pas si l'appareil s'appuie sur
    # le DNS FortiGuard par défaut, donc MANUAL.
    assert CHECKS["dns_configured"](_cfg("")) == (
        "MANUAL", ["section system dns absente"])


# ---------------------------------------------------------------- FA-024

def test_fa024_passe():
    cfg = _cfg(
        "config system autoupdate schedule\n"
        "    set status enable\n"
        "    set frequency automatic\n"
        "end\n"
    )
    assert CHECKS["autoupdate_scheduled"](cfg) == ("PASS", [])


def test_fa024_echoue():
    cfg = _cfg(
        "config system autoupdate schedule\n"
        "    set status disable\n"
        "    set frequency daily\n"
        "end\n"
    )
    statut, problemes = CHECKS["autoupdate_scheduled"](cfg)
    assert statut == "FAIL"
    assert len(problemes) == 2
    # Section absente : on ne devine pas.
    assert CHECKS["autoupdate_scheduled"](_cfg("")) == (
        "MANUAL", ["section system autoupdate schedule absente"])


# ---------------------------------------------------------------- FA-025

def test_fa025_passe():
    cfg = _cfg(
        "config system admin\n"
        "    edit admin\n"
        "        set accprofile super_admin\n"
        "    next\n"
        "    edit secours\n"
        "        set accprofile super_admin\n"
        "    next\n"
        "    edit lecture\n"
        "        set accprofile prof_readonly\n"
        "    next\n"
        "end\n"
    )
    # 2 super_admin (le maximum) et un compte en lecture seule.
    assert CHECKS["limited_super_admin"](cfg) == ("PASS", [])


def test_fa025_echoue():
    cfg = _cfg(
        "config system admin\n"
        "    edit admin\n"
        "        set accprofile super_admin\n"
        "    next\n"
        "    edit admin2\n"
        "        set accprofile super_admin\n"
        "    next\n"
        "    edit admin3\n"
        "        set accprofile super_admin\n"
        "    next\n"
        "end\n"
    )
    assert CHECKS["limited_super_admin"](cfg) == (
        "FAIL", ["admin", "admin2", "admin3"])


# ------------------------------------------------- fixtures et score global

def test_good_conf_score_100():
    rules = load_rules(str(RULES))
    assert len(rules) == 25
    results = run(_fixture("good.conf"), rules)
    assert [r.status for r in results] == ["PASS"] * 25
    assert score(results) == 100.0


def test_bad_conf_score_0():
    rules = load_rules(str(RULES))
    results = run(_fixture("bad.conf"), rules)
    assert [r.status for r in results] == ["FAIL"] * 25
    assert score(results) == 0.0


def test_score_exemple_cahier():
    # Exemple du cahier p. 21 : FA-001 échoue (10), FA-002 échoue (6),
    # FA-003 réussit (6), FA-006 réussit (3) : 9 / 25 = 36 %.
    results = [
        Result("FA-001", "x", "critical", "FAIL"),
        Result("FA-002", "x", "high", "FAIL"),
        Result("FA-003", "x", "high", "PASS"),
        Result("FA-006", "x", "medium", "PASS"),
    ]
    assert score(results) == 36.0


def test_score_none_sans_regle_scoree():
    # NA et MANUAL sont exclues du calcul : s'il ne reste rien,
    # le score ne peut pas être calculé.
    results = [
        Result("FA-015", "x", "high", "NA"),
        Result("FA-006", "x", "medium", "MANUAL"),
    ]
    assert score(results) is None
    assert score([]) is None


def test_profil_trial():
    # Une règle marquée trial_na devient NA sous le profil trial,
    # sans que le moteur essaie de lancer son check.
    rules = [
        {"id": "FA-015", "title": "Chiffrement fort activé",
         "severity": "high", "check": "strong_crypto", "trial_na": True},
        {"id": "FA-002", "title": "x", "severity": "high",
         "check": "no_cleartext_access"},
    ]
    cfg = _cfg(
        "config system interface\n"
        "    edit port1\n"
        "        set allowaccess ping https ssh\n"
        "    next\n"
        "end\n"
    )
    results = run(cfg, rules, profile="trial")
    assert results[0].status == "NA"
    assert results[0].items == ["limite de la licence d'essai"]
    assert results[1].status == "PASS"


def test_profil_trial_trois_regles():
    # Les trois règles trial_na deviennent NA sous le profil trial,
    # les autres gardent leur statut (tout échoue sur bad.conf).
    rules = load_rules(str(RULES))
    results = run(_fixture("bad.conf"), rules, profile="trial")
    par_id = {r.rule_id: r.status for r in results}
    assert par_id["FA-015"] == "NA"
    assert par_id["FA-020"] == "NA"
    assert par_id["FA-024"] == "NA"
    assert sum(1 for s in par_id.values() if s == "NA") == 3
    assert sum(1 for s in par_id.values() if s == "FAIL") == 22
    assert score(results) == 0.0
    # Sur good.conf, les 3 NA sont exclues : le score reste 100 %.
    results = run(_fixture("good.conf"), rules, profile="trial")
    assert score(results) == 100.0


def test_load_rules_fichier_manquant():
    with pytest.raises(FileNotFoundError):
        load_rules("ce-fichier-n-existe-pas.yml")


def test_load_rules_check_inconnu(tmp_path):
    chemin = tmp_path / "regles.yml"
    chemin.write_text(
        "- id: FA-999\n"
        "  title: x\n"
        "  severity: low\n"
        "  check: check_inexistant\n",
        encoding="utf-8")
    with pytest.raises(ValueError, match="FA-999"):
        load_rules(str(chemin))


# ---------------------------------------------------------------- commandes

def test_cli_audit_good_conf(tmp_path, monkeypatch, capsys):
    # L'historique va dans un dossier temporaire, pas dans le vrai home.
    monkeypatch.setenv("HOME", str(tmp_path))
    rc = main(["audit", str(GOOD), "--rules", str(RULES)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Score de conformité : 100.0 %" in out
    assert out.count("PASS") == 25
    historique = json.loads(
        (tmp_path / ".fortiaudit" / "scores.json").read_text(encoding="utf-8"))
    assert len(historique) == 1
    assert historique[0]["fichier"] == "good.conf"
    assert historique[0]["score"] == 100.0
    assert historique[0]["reussies"] == 25
    assert historique[0]["total"] == 25
    assert historique[0]["regles_en_echec"] == []


def test_cli_audit_bad_conf_et_trend(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    # Sans historique : message clair.
    assert main(["trend"]) == 0
    assert "Aucun audit enregistré" in capsys.readouterr().out
    # L'audit de bad.conf : 0 %, avec une remédiation sous chaque FAIL.
    assert main(["audit", str(BAD), "--rules", str(RULES)]) == 0
    out = capsys.readouterr().out
    assert "Score de conformité : 0.0 %" in out
    assert "→" in out
    # trend affiche l'entrée : fichier, score, réussies/total.
    assert main(["trend"]) == 0
    out = capsys.readouterr().out
    assert "bad.conf" in out
    assert "0.0 %" in out
    assert "(0/25)" in out


def test_cli_audit_fichier_manquant(capsys):
    assert main(["audit", "ce-fichier-n-existe-pas.conf"]) == 1
    assert "introuvable" in capsys.readouterr().out


def test_cli_audit_regles_manquantes(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert main(["audit", str(GOOD), "--rules", "regles-absentes.yml"]) == 1
    assert "introuvable" in capsys.readouterr().out
