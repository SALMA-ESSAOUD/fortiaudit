"""FortiAudit : sauvegarde Git, audit de conformité et documentation.

Le programme ne modifie jamais le pare-feu : il lit un fichier de
configuration et produit un rapport.
"""
import argparse
import json
import sys

from fortiaudit.backup import cmd_backup
from fortiaudit.parser import parse


def cmd_parse(args):
    """Affiche une configuration en JSON (semaine 4).

    `fortiaudit parse <fichier.conf>` lit le fichier et affiche
    le dictionnaire du parseur en JSON. L'option --json est acceptée
    pour être explicite : la sortie est du JSON dans les deux cas.
    En cas d'erreur (fichier introuvable, fichier mal formé),
    le message est clair et le code de retour est 1.
    """
    try:
        with open(args.config, encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        print(f"Erreur : fichier introuvable : {args.config}")
        return 1
    except UnicodeDecodeError:
        print(f"Erreur : le fichier n'est pas du texte UTF-8 : {args.config}")
        return 1
    try:
        cfg = parse(text)
    except ValueError as e:
        print(f"Erreur : {args.config} : {e}")
        return 1
    print(json.dumps(cfg, indent=2, ensure_ascii=False))
    return 0


def cmd_audit(args):
    """Audite une configuration (semaine 5)."""
    print("audit : pas encore implémenté (semaine 5).")
    return 1


def cmd_doc(args):
    """Génère la documentation (semaine 7)."""
    print("doc : pas encore implémenté (semaine 7).")
    return 1


def cmd_explain(args):
    """Explique un résultat avec l'IA (semaine 8)."""
    print("explain : pas encore implémenté (semaine 8).")
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="fortiaudit",
        description="Audit de configuration FortiGate, en lecture seule.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_backup = sub.add_parser("backup", help="Sauvegarder la configuration (Git).")
    p_backup.add_argument("config", help="Fichier .conf exporté du FortiGate.")
    p_backup.add_argument("--repo", default="../fortiaudit-backups",
                          help="Dépôt privé des sauvegardes (défaut : ../fortiaudit-backups).")
    p_backup.set_defaults(func=cmd_backup)

    p_parse = sub.add_parser("parse", help="Afficher une configuration en JSON.")
    p_parse.add_argument("config", help="Fichier .conf à lire.")
    p_parse.add_argument("--json", action="store_true",
                         help="Afficher le résultat en JSON (c'est déjà le cas par défaut).")
    p_parse.set_defaults(func=cmd_parse)

    p_audit = sub.add_parser("audit", help="Auditer une configuration.")
    p_audit.add_argument("config", help="Fichier .conf à auditer.")
    p_audit.set_defaults(func=cmd_audit)

    p_doc = sub.add_parser("doc", help="Générer la documentation.")
    p_doc.add_argument("config", help="Fichier .conf à documenter.")
    p_doc.set_defaults(func=cmd_doc)

    p_explain = sub.add_parser("explain", help="Expliquer un résultat (IA).")
    p_explain.add_argument("finding", help="Identifiant du résultat, ex. FA-002.")
    p_explain.set_defaults(func=cmd_explain)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
