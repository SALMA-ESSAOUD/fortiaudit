"""Tests du module de rapport (semaine 6).

On vérifie les quatre formats (Markdown, HTML, CSV, JSON),
l'échappement HTML (un nom d'objet malveillant ne doit jamais
être interprété par le navigateur), le filtre par sévérité
(le score affiché reste le score global) et la commande
`fortiaudit report` avec ses options.

On lance avec : pytest
depuis la racine du projet (le dossier qui contient pyproject.toml).
Les chemins des fixtures sont calculés depuis ce fichier, donc les
tests passent quel que soit le dossier d'où on lance pytest.
"""
import csv
import io
import json
from pathlib import Path

import pytest

from fortiaudit.audit import Result, load_rules, run, score
from fortiaudit.cli import main
from fortiaudit.parser import parse, read_header
from fortiaudit.report import render

ICI = Path(__file__).parent
GOOD = ICI / "fixtures" / "good.conf"
BAD = ICI / "fixtures" / "bad.conf"
RICH = ICI / "fixtures" / "rich.conf"
RULES = ICI.parent / "rules" / "fortiaudit.yml"


def _resultats(fixture, profile=None):
    """Les résultats d'audit d'une fixture, avec son score et son en-tête."""
    texte = (ICI / "fixtures" / fixture).read_text(encoding="utf-8")
    rules = load_rules(str(RULES))
    results = run(parse(texte), rules, profile=profile)
    return results, score(results), read_header(texte)


def test_render_md_good_conf():
    results, s, header = _resultats("good.conf")
    rapport = render(results, s, header, format="md")
    assert "# Rapport d'audit FortiAudit" in rapport
    assert "Score de conformité : 100.0 %" in rapport
    assert "FortiOS 8.0.1" in rapport
    assert rapport.count("| PASS |") == 25


def test_render_md_bad_conf():
    results, s, header = _resultats("bad.conf")
    rapport = render(results, s, header, format="md")
    assert "Score de conformité : 0.0 %" in rapport
    assert "## À corriger" in rapport
    # Chaque échec est suivi de sa remédiation.
    assert rapport.count("→") == 25


def test_render_md_filtre_severite():
    results, s, header = _resultats("bad.conf")
    rapport = render(results, s, header, format="md", severity="critical")
    # Seules les règles critiques sont listées : FA-001 et FA-022.
    assert "FA-001" in rapport
    assert "FA-022" in rapport
    assert "FA-002" not in rapport
    assert "FA-015" not in rapport
    # Mais le score affiché reste le score global (0.0 %).
    assert "Score de conformité : 0.0 %" in rapport
    assert "Filtre : seules les règles de gravité Critique" in rapport


def test_render_html_echappe():
    # Un nom d'objet malveillant ne doit jamais être interprété.
    results = [
        Result("FA-019", "Objets d'adresse jamais utilisés", "low", "FAIL",
               ["<script>alert(1)</script>"], "Supprimer <b>l'objet</b>."),
    ]
    rapport = render(results, 0.0, {}, format="html")
    assert "<script>alert(1)</script>" not in rapport
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rapport
    # html.escape échappe aussi l'apostrophe (&#x27;).
    assert "Supprimer &lt;b&gt;l&#x27;objet&lt;/b&gt;." in rapport
    assert "<style>" in rapport
    assert "</html>" in rapport
    # Le HTML est autonome : pas de feuille de style externe.
    assert "<link" not in rapport


def test_render_html_contenu():
    results, s, header = _resultats("good.conf")
    rapport = render(results, s, header, format="html")
    assert "Score de conformité : 100.0 %" in rapport
    assert rapport.count('class="PASS"') == 25
    assert "À corriger" not in rapport


def test_render_csv():
    results, s, header = _resultats("bad.conf")
    rapport = render(results, s, header, format="csv")
    lignes = list(csv.DictReader(io.StringIO(rapport)))
    assert len(lignes) == 25
    assert set(lignes[0]) == {"rule_id", "title", "severity", "status",
                               "items", "remediation"}
    assert lignes[0]["rule_id"] == "FA-001"
    assert lignes[0]["status"] == "FAIL"
    assert lignes[0]["remediation"]


def test_render_json():
    results, s, header = _resultats("rich.conf")
    donnees = json.loads(render(results, s, header, format="json"))
    assert donnees["score"] == s
    assert donnees["fortios"]["version"] == "8.0.1"
    assert len(donnees["resultats"]) == 25
    assert donnees["resume"]["PASS"] + donnees["resume"]["FAIL"] \
        + donnees["resume"]["NA"] + donnees["resume"]["MANUAL"] == 25
    assert donnees["filtre_severite"] is None


def test_render_rich_conf_score():
    # rich.conf : 13 PASS, 11 FAIL, 1 MANUAL (FA-023).
    # Poids réussis 46, poids scorés 89 : 46 / 89 = 51.7 %.
    results, s, header = _resultats("rich.conf")
    resume = {"PASS": 0, "FAIL": 0, "NA": 0, "MANUAL": 0}
    for r in results:
        resume[r.status] += 1
    assert resume == {"PASS": 13, "FAIL": 11, "NA": 0, "MANUAL": 1}
    assert s == 51.7


def test_render_format_inconnu():
    with pytest.raises(ValueError, match="format inconnu"):
        render([], 100.0, {}, format="pdf")


def test_render_severite_inconnue():
    with pytest.raises(ValueError, match="gravité inconnue"):
        render([], 100.0, {}, format="md", severity="urgent")


# ---------------------------------------------------------------- commandes

def test_cli_report_md(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    rc = main(["report", str(GOOD), "--rules", str(RULES)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "# Rapport d'audit FortiAudit" in out
    assert "Score de conformité : 100.0 %" in out


def test_cli_report_json_et_severite(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    rc = main(["report", str(BAD), "--rules", str(RULES),
               "--format", "json", "--severity", "critical"])
    assert rc == 0
    donnees = json.loads(capsys.readouterr().out)
    # Le score reste le score global (0.0 %), seules 2 règles listées.
    assert donnees["score"] == 0.0
    assert [r["rule_id"] for r in donnees["resultats"]] == ["FA-001", "FA-022"]
    assert donnees["filtre_severite"] == "critical"


def test_cli_report_html_sortie_fichier(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    sortie = tmp_path / "rapport.html"
    rc = main(["report", str(RICH), "--rules", str(RULES),
               "--format", "html", "--output", str(sortie)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Rapport écrit dans" in out
    assert "51.7 %" in out
    contenu = sortie.read_text(encoding="utf-8")
    assert "Score de conformité : 51.7 %" in contenu
    assert "<style>" in contenu


def test_cli_report_csv_sortie_fichier(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    sortie = tmp_path / "rapport.csv"
    rc = main(["report", str(GOOD), "--rules", str(RULES),
               "--format", "csv", "--output", str(sortie)])
    assert rc == 0
    assert "Rapport écrit dans" in capsys.readouterr().out
    lignes = list(csv.DictReader(io.StringIO(
        sortie.read_text(encoding="utf-8"))))
    assert len(lignes) == 25
    assert all(l["status"] == "PASS" for l in lignes)


def test_cli_report_profil_trial(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    rc = main(["report", str(BAD), "--rules", str(RULES),
               "--format", "json", "--profile", "trial"])
    assert rc == 0
    donnees = json.loads(capsys.readouterr().out)
    par_id = {r["rule_id"]: r["status"] for r in donnees["resultats"]}
    assert par_id["FA-015"] == "NA"
    assert par_id["FA-020"] == "NA"
    assert par_id["FA-024"] == "NA"
    assert donnees["score"] == 0.0


def test_cli_report_fichier_manquant(capsys):
    assert main(["report", "ce-fichier-n-existe-pas.conf"]) == 1
    assert "introuvable" in capsys.readouterr().out
