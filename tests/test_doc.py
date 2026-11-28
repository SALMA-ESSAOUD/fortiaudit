"""Tests de la documentation automatique (semaine 7).

On vérifie le schéma Mermaid (interfaces + politiques, noms
désinfectés), le masquage des secrets (aucun secret ne sort
dans la doc), les deux sorties (Markdown et HTML, mêmes données),
le fichier de référence (golden file) et la commande
`fortiaudit doc`.

On lance avec : pytest
depuis la racine du projet (le dossier qui contient pyproject.toml).
Les chemins des fixtures sont calculés depuis ce fichier, donc les
tests passent quel que soit le dossier d'où on lance pytest.
"""
from pathlib import Path

import pytest

from fortiaudit.audit import load_rules, run, score
from fortiaudit.cli import main
from fortiaudit.doc import build_context, md_cell, render_doc
from fortiaudit.doc.diagram import mermaid
from fortiaudit.doc.redact import redact
from fortiaudit.parser import parse

ICI = Path(__file__).parent
GOOD = ICI / "fixtures" / "good.conf"
BAD = ICI / "fixtures" / "bad.conf"
RICH = ICI / "fixtures" / "rich.conf"
DEMO = ICI / "fixtures" / "demo.conf"
SECRET = ICI / "fixtures" / "secret.conf"
GOLDEN = ICI / "fixtures" / "good.doc.md"
RULES = ICI.parent / "rules" / "fortiaudit.yml"
DATE_FIXE = "2026-11-28"


def _contexte(fixture, profile=None):
    """Le contexte de documentation d'une fixture, avec son audit."""
    texte = (ICI / "fixtures" / fixture).read_text(encoding="utf-8")
    rules = load_rules(str(RULES))
    cfg = parse(texte)
    results = run(cfg, rules, profile=profile)
    return cfg, texte, results, score(results)


def _doc(fixture, format="md", profile=None):
    """La documentation d'une fixture, avec une date fixe."""
    cfg, texte, results, s = _contexte(fixture, profile)
    return render_doc(cfg, texte, results, s, date=DATE_FIXE, format=format)


# ------------------------------------------------------------------ schéma

def test_mermaid_interfaces():
    texte = GOOD.read_text(encoding="utf-8")
    schema = mermaid(parse(texte))
    assert schema.startswith("flowchart LR")
    assert "FGT((FortiGate))" in schema
    assert 'port1["port1 : lan<br/>192.168.122.228"] --- FGT' in schema
    assert 'port2["port2 : wan<br/>DHCP"] --- FGT' in schema


def test_mermaid_politiques():
    texte = GOOD.read_text(encoding="utf-8")
    schema = mermaid(parse(texte))
    assert 'port1 -->|"LAN-to-WAN : HTTPS, DNS (accept)"| port2' in schema
    assert 'port1 -->|"LAN-to-WAN-PING : PING (accept)"| port2' in schema


def test_mermaid_politique_refusee_pointillee():
    cfg = {
        "system interface": {
            "port1": {"role": ["lan"]},
            "port2": {"role": ["wan"]},
        },
        "firewall policy": {
            "1": {"name": ["Ouvre"], "srcintf": ["port1"],
                  "dstintf": ["port2"], "service": ["HTTPS"],
                  "action": ["accept"]},
            "2": {"name": ["Ferme"], "srcintf": ["port1"],
                  "dstintf": ["port2"], "service": ["ALL"],
                  "action": ["deny"]},
        },
    }
    schema = mermaid(cfg)
    assert 'port1 -->|"Ouvre : HTTPS (accept)"| port2' in schema
    assert 'port1 -.->|"Ferme : ALL (deny)"| port2' in schema


def test_mermaid_politique_desactivee():
    cfg = {
        "system interface": {
            "port1": {"role": ["lan"]},
            "port2": {"role": ["wan"]},
        },
        "firewall policy": {
            "1": {"name": ["Morte"], "srcintf": ["port1"],
                  "dstintf": ["port2"], "service": ["HTTPS"],
                  "action": ["accept"], "status": ["disable"]},
        },
    }
    assert "Morte" not in mermaid(cfg)


def test_mermaid_noms_speciaux():
    cfg = {
        "system interface": {
            "WAN-1 (fibre)": {"ip": ["203.0.113.2", "255.255.255.0"],
                              "role": ["wan"]},
            "port1": {"ip": ["192.168.1.1", "255.255.255.0"],
                      "role": ["lan"]},
            "a-b": {"role": ["lan"]},
            "a_b": {"role": ["lan"]},
        },
        "firewall policy": {
            "1": {"name": ['Test|A"B'], "srcintf": ["port1"],
                  "dstintf": ["WAN-1 (fibre)"], "service": ["HTTPS"],
                  "action": ["accept"]},
        },
    }
    schema = mermaid(cfg)
    # L'identifiant ne garde que lettres, chiffres et tirets bas.
    assert "WAN_1__fibre_" in schema
    # Deux noms différents ne donnent pas le même identifiant.
    assert "a_b_2" in schema
    # L'étiquette échappe guillemet et barre verticale.
    assert "Test/A'B" in schema
    assert 'Test|A"B' not in schema


# ----------------------------------------------------------------- masquage

def test_redact_enc():
    assert redact("set auth-pwd ENC abc123def") == "set auth-pwd ENC ***"
    assert redact("mot de passe ENC xxxxxx") == "mot de passe ENC ***"


def test_redact_mot_cle():
    assert redact("password hunter2") == "password ***"
    assert redact("clé privée : private-key abcdef") == \
        "clé privée : private-key ***"
    # Le texte normal n'est pas touché.
    assert redact("Politique de mots de passe activée") == \
        "Politique de mots de passe activée"
    assert redact("Score de conformité : 100.0 %") == \
        "Score de conformité : 100.0 %"


# ------------------------------------------------------------- documentation

def test_doc_md_sections():
    md = _doc("good.conf")
    for titre in ("## 1. Vue d'ensemble", "## 2. Interfaces et adressage",
                  "## 3. Routage", "## 4. Politiques", "## 5. Objets",
                  "## 6. Administration",
                  "## 7. Journalisation, SNMP et NTP",
                  "## 8. Résultats de l'audit"):
        assert titre in md
    assert "```mermaid" in md
    assert "flowchart LR" in md
    assert "Documentation technique — FortiGate" in md
    assert "FortiOS 8.0.1 (build 0245, FGVMK6)" in md


def test_doc_html_sections():
    html = _doc("good.conf", format="html")
    assert "<style>" in html
    assert "</html>" in html
    assert "<link" not in html
    assert "<pre>" in html
    assert "flowchart LR" in html
    for titre in ("1. Vue d'ensemble", "4. Politiques",
                  "8. Résultats de l'audit"):
        assert titre in html


def test_doc_html_echappe():
    # Un nom d'objet malveillant ne doit jamais être interprété.
    cfg = {"firewall address": {
        "<script>alert(1)</script>": {"subnet": ["10.0.0.0",
                                                 "255.255.255.0"]}}}
    html = render_doc(cfg, "", date=DATE_FIXE, format="html")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_doc_md_table_echappe():
    # Une barre verticale dans un nom ne doit pas casser le tableau.
    cfg = {"firewall address": {
        "A|B": {"subnet": ["10.0.0.0", "255.255.255.0"]}}}
    md = render_doc(cfg, "", date=DATE_FIXE, format="md")
    assert "| A/B | sous-réseau | 10.0.0.0 255.255.255.0 |" in md
    assert "A|B" not in md
    assert md_cell("a|b\nc") == "a/b c"


def test_golden_file():
    texte = GOOD.read_text(encoding="utf-8")
    rules = load_rules(str(RULES))
    cfg = parse(texte)
    results = run(cfg, rules)
    genere = render_doc(cfg, texte, results, score(results),
                        date=DATE_FIXE, format="md")
    assert genere == GOLDEN.read_text(encoding="utf-8")


def test_doc_audit_bon():
    md = _doc("good.conf")
    assert "Score de conformité : 100.0 %" in md
    assert "25 réussies sur 25 scorées" in md
    assert "À corriger" not in md


def test_doc_audit_rich():
    md = _doc("rich.conf")
    assert "Score de conformité : 51.7 %" in md
    assert "## 8. Résultats de l'audit" in md
    assert "### À corriger" in md
    assert "FA-002" in md
    assert "→" in md


def test_doc_perimetre():
    md = _doc("good.conf")
    assert "### Périmètre audité" in md
    assert "2 politiques (1, 2)" in md
    assert "2 interfaces (port1, port2)" in md
    assert "LAN-net" in md
    assert "Toutes les règles ont été couvertes." in md
    md_riche = _doc("rich.conf")
    assert "règles à vérifier à la main (FA-023)" in md_riche


def test_doc_sans_audit():
    texte = GOOD.read_text(encoding="utf-8")
    md = render_doc(parse(texte), texte, date=DATE_FIXE, format="md")
    assert "Audit non réalisé pour cette documentation." in md
    assert "## 1. Vue d'ensemble" in md


def test_doc_demo():
    md = _doc("demo.conf")
    assert "Documentation technique — FGT-DEMO" in md
    assert "30 politiques" in md
    for nom in ("port1", "port2", "port3", "port4", "port5", "port6"):
        assert nom in md
    assert "Score de conformité : 92.2 %" in md
    assert "OLD-Test-net" in md
    cfg, texte, _, _ = _contexte("demo.conf")
    schema = mermaid(cfg)
    # 30 politiques, une flèche chacune (accept pleines, deny pointillées).
    assert schema.count("-->") + schema.count("-.->") == 30
    assert "WAN-to-DMZ-Web" in schema


def test_doc_secret_fixture():
    for format in ("md", "html"):
        doc = _doc("secret.conf", format=format)
        assert "FAKESECRET123456" not in doc
        assert "ANOTHERFAKE789" not in doc


def test_render_format_inconnu():
    with pytest.raises(ValueError, match="format inconnu"):
        render_doc({}, "", format="pdf")


def test_build_context_hld():
    cfg, texte, results, s = _contexte("good.conf")
    ctx = build_context(cfg, texte, results, s, date=DATE_FIXE)
    assert ctx["nom"] == "FortiGate"
    assert [z["role"] for z in ctx["zones"]] == ["lan", "wan"]
    assert ctx["flux"][0]["exemple"] == "LAN-to-WAN"
    assert ctx["diagram"].startswith("flowchart LR")


# ---------------------------------------------------------------- commandes

def test_cli_doc(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    dossier = tmp_path / "docs"
    rc = main(["doc", str(GOOD), "--rules", str(RULES),
               "--out", str(dossier)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Documentation écrite dans" in out
    assert "100.0 %" in out
    md = (dossier / "doc.md").read_text(encoding="utf-8")
    html = (dossier / "doc.html").read_text(encoding="utf-8")
    assert "Score de conformité : 100.0 %" in md
    assert "```mermaid" in md
    assert "flowchart LR" in html
    assert "<style>" in html


def test_cli_doc_fichier_manquant(capsys):
    assert main(["doc", "ce-fichier-n-existe-pas.conf"]) == 1
    assert "introuvable" in capsys.readouterr().out
