#!/usr/bin/env python3
"""Évalue honnêtement les explications de l'IA (semaine 8, cahier étape 3).

Lance `explain` sur 10 constats variés et enregistre les réponses
(anonymisées puis restaurées pour la lecture) dans un fichier JSON,
avec une grille de classement à remplir par une relecture humaine :
correcte, partiellement correcte, fausse. Une réponse rejetée (JSON
invalide) compte directement comme fausse.

Le script est résilient : le fichier est écrit après chaque constat
(rien n'est perdu si le modèle s'arrête en cours de route), une
erreur du modèle (erreur HTTP, délai dépassé, connexion coupée)
déclenche une nouvelle tentative après 10 secondes, et si le modèle
ne répond toujours pas, le constat est enregistré comme
« erreur modèle » et l'évaluation continue avec les suivants
(elle ne s'arrête jamais sur une erreur).

Usage :
    python3 tools/evaluate_explain.py [--out evaluation-ia.json]

Le modèle doit tourner (Ollama + `ollama pull qwen2.5:3b`). Le script
ne fabrique aucune réponse : sans modèle joignable, chaque constat
est enregistré comme une erreur du modèle.
"""
import argparse
import json
import sys
import time
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from fortiaudit.ai.explain import build_constat, build_prompt, explain_finding
from fortiaudit.ai.llm import LLMError, configuration
from fortiaudit.audit import load_rules, run
from fortiaudit.parser import parse

RACINE = Path(__file__).resolve().parent.parent
REGLES = RACINE / "rules" / "fortiaudit.yml"
FIXTURES = RACINE / "tests" / "fixtures"

# Les 10 constats de l'évaluation : variés (gravités, types, fixtures).
# bad.conf échoue sur les 25 règles, rich.conf sur 11, demo.conf sur 3.
CONSTATS = [
    ("bad.conf", "FA-001"),    # critique : politique tout vers tout
    ("rich.conf", "FA-002"),   # haute : HTTP en clair sur port1
    ("rich.conf", "FA-004"),   # moyenne : mot de passe trop court (8)
    ("bad.conf", "FA-007"),    # moyenne : pas de serveur Syslog
    ("demo.conf", "FA-009"),   # moyenne : politique 29 sans journalisation
    ("bad.conf", "FA-013"),    # haute : pas de verrouillage après échecs
    ("bad.conf", "FA-016"),    # moyenne : pas d'utilisateur SNMPv3
    ("demo.conf", "FA-019"),   # basse : objets inutilisés (noms à masquer)
    ("demo.conf", "FA-020"),   # moyenne : 11 politiques sans profils
    ("rich.conf", "FA-022"),   # critique : admin autorisé depuis le WAN
]

PAUSE_ENTRE_CONSTATS = 10   # secondes : laisse Ollama respirer
PAUSE_AVANT_REESSAI = 10    # secondes : laisse le modèle se remettre


def ecrire(sortie, resultats):
    """Écrit le fichier JSON (après chaque constat : rien n'est perdu)."""
    donnees = {
        "date": date.today().isoformat(),
        "modele": configuration()["model"],
        "base_url": configuration()["base_url"],
        "grille": ("classement : correcte / partiellement correcte / "
                   "fausse — à remplir après relecture de chaque réponse. "
                   "Un constat en « erreur modèle » n'a pas de réponse "
                   "à classer : il se reporte tel quel dans le README."),
        "resultats": resultats,
    }
    Path(sortie).write_text(json.dumps(donnees, indent=2, ensure_ascii=False),
                            encoding="utf-8")


def evaluer(sortie):
    """Lance l'évaluation et écrit le fichier JSON. Renvoie 0 ou 1."""
    regles = load_rules(str(REGLES))
    resultats = []
    for numero, (fichier, regle_id) in enumerate(CONSTATS, start=1):
        cfg = parse((FIXTURES / fichier).read_text(encoding="utf-8"))
        resultats_audit = run(cfg, regles)
        result = next((r for r in resultats_audit if r.rule_id == regle_id),
                      None)
        if result is None or result.status != "FAIL":
            print(f"Erreur : {regle_id} n'est pas en échec sur {fichier}.")
            return 1
        constat, _mapping = build_constat(result, cfg)
        try:
            explication = explain_finding(result, cfg)
            validation = "valide"
            classement = ""      # à remplir par relecture humaine
            commentaire = ""
        except ValueError as e:
            explication = {"explication": "", "risque": "",
                           "correction_cli": ""}
            validation = f"invalide : {e}"
            classement = "fausse"   # une réponse rejetée compte comme fausse
            commentaire = "Réponse de l'IA rejetée (JSON invalide)."
        except (LLMError, OSError) as e:
            print(f"{regle_id} ({fichier}) : erreur du modèle ({e}), "
                  f"nouvelle tentative dans {PAUSE_AVANT_REESSAI} s…")
            time.sleep(PAUSE_AVANT_REESSAI)
            try:
                explication = explain_finding(result, cfg)
                validation = "valide (2e tentative)"
                classement = ""
                commentaire = ""
            except (LLMError, ValueError, OSError) as e2:
                explication = {"explication": "", "risque": "",
                               "correction_cli": ""}
                validation = f"erreur modèle : {e2}"
                classement = ""
                commentaire = ("Le modèle n'a pas répondu (2 tentatives). "
                               "Aucune réponse à classer : à reporter "
                               "comme « erreur modèle » dans le README.")
        resultats.append({
            "fixture": fichier,
            "regle": regle_id,
            "titre": result.title,
            "gravite": result.severity,
            "constat_anonymise": constat,
            "prompt": build_prompt(constat),
            "explication": explication["explication"],
            "risque": explication["risque"],
            "correction_cli": explication["correction_cli"],
            "validation": validation,
            "classement": classement,
            "commentaire": commentaire,
        })
        ecrire(sortie, resultats)
        print(f"{regle_id} ({fichier}) : {validation}, "
              f"classement : {classement or 'à remplir'}")
        if numero < len(CONSTATS):
            time.sleep(PAUSE_ENTRE_CONSTATS)
    erreurs = sum(1 for r in resultats
                  if r["validation"].startswith("erreur"))
    fausses = sum(1 for r in resultats if r["classement"] == "fausse")
    print(f"\nÉvaluation écrite dans {sortie} : "
          f"{len(resultats)} constats, {fausses} fausse(s) automatique(s), "
          f"{erreurs} erreur(s) du modèle.")
    print("Relis chaque réponse, remplis le classement dans le fichier, "
          "puis reporte le bilan dans le tableau « Évaluation de l'IA » "
          "du README.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Évalue les explications de l'IA sur 10 constats.")
    parser.add_argument("--out", default="evaluation-ia.json",
                        help="Fichier JSON de sortie "
                             "(défaut : evaluation-ia.json).")
    args = parser.parse_args(argv)
    return evaluer(args.out)


if __name__ == "__main__":
    sys.exit(main())
