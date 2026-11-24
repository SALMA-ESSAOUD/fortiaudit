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


# ------------------------------------------------- fixtures et score global

def test_good_conf_score_100():
    rules = load_rules(str(RULES))
    assert len(rules) == 10
    results = run(_fixture("good.conf"), rules)
    assert [r.status for r in results] == ["PASS"] * 10
    assert score(results) == 100.0


def test_bad_conf_score_0():
    rules = load_rules(str(RULES))
    results = run(_fixture("bad.conf"), rules)
    assert [r.status for r in results] == ["FAIL"] * 10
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
    assert out.count("PASS") == 10
    historique = json.loads(
        (tmp_path / ".fortiaudit" / "scores.json").read_text(encoding="utf-8"))
    assert len(historique) == 1
    assert historique[0]["fichier"] == "good.conf"
    assert historique[0]["score"] == 100.0
    assert historique[0]["reussies"] == 10
    assert historique[0]["total"] == 10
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
    assert "(0/10)" in out


def test_cli_audit_fichier_manquant(capsys):
    assert main(["audit", "ce-fichier-n-existe-pas.conf"]) == 1
    assert "introuvable" in capsys.readouterr().out


def test_cli_audit_regles_manquantes(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert main(["audit", str(GOOD), "--rules", "regles-absentes.yml"]) == 1
    assert "introuvable" in capsys.readouterr().out
