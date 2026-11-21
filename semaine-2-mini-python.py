#!/usr/bin/env python3
"""Semaine 2 - Mini-exercice Python pour FortiAudit.

Objectif : lire un fichier ligne par ligne, compter les lignes `set`,
puis découper une ligne avec guillemets avec le module shlex.

Usage :
    python3 semaine-2-mini-python.py tests/fixtures/good.conf
"""
import shlex
import sys


def main(path: str) -> None:
    with open(path, encoding="utf-8") as f:
        lines = f.readlines()

    nb_set = sum(1 for line in lines if line.strip().startswith("set "))
    print(f"Fichier : {path}")
    print(f"Nombre total de lignes : {len(lines)}")
    print(f"Nombre de lignes 'set' : {nb_set}")
    print()

    # Exemple shlex : une ligne avec guillemets
    exemple = 'set service "HTTPS" "DNS"'
    print(f"Ligne testée : {exemple}")
    print(f"Découpée avec shlex : {shlex.split(exemple)}")
    print("Sans shlex, un simple split() casserait les guillemets.")
    print("Avec shlex, 'HTTPS' et 'DNS' restent deux valeurs propres.")


if __name__ == "__main__":
    chemin = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/good.conf"
    main(chemin)
