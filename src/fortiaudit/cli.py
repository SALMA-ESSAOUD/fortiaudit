"""FortiAudit : sauvegarde Git, audit de conformité et documentation.

Le programme ne modifie jamais le pare-feu : il lit un fichier de
configuration et produit un rapport.
"""
import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from fortiaudit.audit import load_rules, run, score
from fortiaudit.parser import read_header
from fortiaudit.report import render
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


def _scores_path():
    """Chemin de l'historique des scores (dans le dossier de l'utilisateur)."""
    return Path.home() / ".fortiaudit" / "scores.json"


def _enregistrer_score(entree):
    """Ajoute une entrée à l'historique des scores (crée le dossier si besoin)."""
    chemin = _scores_path()
    chemin.parent.mkdir(parents=True, exist_ok=True)
    try:
        historique = json.loads(chemin.read_text(encoding="utf-8"))
        if not isinstance(historique, list):
            historique = []
    except (FileNotFoundError, json.JSONDecodeError):
        historique = []
    historique.append(entree)
    chemin.write_text(json.dumps(historique, indent=2, ensure_ascii=False),
                      encoding="utf-8")


def cmd_audit(args):
    """Audite une configuration (semaine 5).

    `fortiaudit audit <fichier.conf>` lit le fichier, le parse,
    charge les règles et affiche une ligne par résultat, puis le
    score de conformité. Chaque audit est enregistré dans
    l'historique ~/.fortiaudit/scores.json. En cas d'erreur
    (fichier introuvable, fichier mal formé, règles introuvables),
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
    try:
        rules = load_rules(args.rules)
    except FileNotFoundError as e:
        print(f"Erreur : {e}")
        return 1
    except ValueError as e:
        print(f"Erreur : {e}")
        return 1
    results = run(cfg, rules, profile=args.profile)
    for r in results:
        ligne = f"{r.status:<8}{r.rule_id:<8}{r.title}"
        if r.items:
            ligne += f"  {r.items}"
        print(ligne)
        if r.status == "FAIL" and r.remediation:
            print(f"         → {r.remediation}")
    s = score(results)
    if s is None:
        print("Score de conformité : non calculable (aucune règle scorée)")
    else:
        print(f"Score de conformité : {s} %")
    reussies = sum(1 for r in results if r.status == "PASS")
    total = sum(1 for r in results if r.status in ("PASS", "FAIL"))
    _enregistrer_score({
        "date": datetime.now().isoformat(timespec="seconds"),
        "fichier": Path(args.config).name,
        "score": s,
        "reussies": reussies,
        "total": total,
        "regles_en_echec": [r.rule_id for r in results if r.status == "FAIL"],
    })
    return 0


def cmd_trend(args):
    """Affiche l'historique des scores (semaine 5).

    `fortiaudit trend` lit ~/.fortiaudit/scores.json et affiche
    une ligne par audit : date, fichier, score, réussies/total.
    """
    chemin = _scores_path()
    try:
        historique = json.loads(chemin.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        historique = []
    if not historique:
        print("Aucun audit enregistré pour l'instant.")
        return 0
    for e in historique:
        s = e.get("score")
        score_texte = f"{s} %" if s is not None else "non calculable"
        print(f"{e.get('date', '?')}  {e.get('fichier', '?')}  "
              f"{score_texte}  ({e.get('reussies', 0)}/{e.get('total', 0)})")
    return 0


def cmd_report(args):
    """Génère un rapport d'audit (semaine 6).

    `fortiaudit report <fichier.conf>` audite la configuration
    puis produit le rapport dans le format demandé : Markdown
    (défaut), HTML, CSV ou JSON. L'option --severity ne filtre
    que les règles listées dans le rapport : le score affiché
    reste le score global. Avec --output, le rapport est écrit
    dans un fichier ; sans --output, il est affiché. En cas
    d'erreur (fichier introuvable, fichier mal formé, règles
    introuvables), le message est clair et le code de retour
    est 1.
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
    try:
        rules = load_rules(args.rules)
    except FileNotFoundError as e:
        print(f"Erreur : {e}")
        return 1
    except ValueError as e:
        print(f"Erreur : {e}")
        return 1
    results = run(cfg, rules, profile=args.profile)
    s = score(results)
    header = read_header(text)
    try:
        rapport = render(results, s, header, format=args.format,
                         severity=args.severity)
    except ValueError as e:
        print(f"Erreur : {e}")
        return 1
    if args.output:
        try:
            Path(args.output).write_text(rapport, encoding="utf-8")
        except OSError as e:
            print(f"Erreur : impossible d'écrire {args.output} : {e}")
            return 1
        print(f"Rapport écrit dans {args.output} "
              f"(score : {_score_texte(s)})")
    else:
        print(rapport, end="")
    return 0


def _score_texte(s):
    """« 92.3 % » ou « non calculable », pour le message de sortie."""
    return f"{s} %" if s is not None else "non calculable"


def cmd_doc(args):
    """Génère la documentation (semaine 7).

    `fortiaudit doc <fichier.conf> --out docs/` audite la
    configuration puis écrit la documentation dans le dossier :
    doc.md et doc.html. En cas d'erreur (fichier introuvable,
    fichier mal formé, règles introuvables, dossier inscriptible),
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
    try:
        rules = load_rules(args.rules)
    except FileNotFoundError as e:
        print(f"Erreur : {e}")
        return 1
    except ValueError as e:
        print(f"Erreur : {e}")
        return 1
    results = run(cfg, rules, profile=args.profile)
    s = score(results)
    try:
        from fortiaudit.doc import write_doc
        md, html = write_doc(cfg, text, results, s, args.out)
    except OSError as e:
        print(f"Erreur : impossible d'écrire dans {args.out} : {e}")
        return 1
    print(f"Documentation écrite dans {args.out} : {md.name} et "
          f"{html.name} (score : {_score_texte(s)})")
    return 0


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
    p_audit.add_argument("--profile", default=None,
                         help="Profil : 'trial' classe en NA les règles trial_na.")
    p_audit.add_argument("--rules", default="rules/fortiaudit.yml",
                         help="Fichier YAML des règles (défaut : rules/fortiaudit.yml).")
    p_audit.set_defaults(func=cmd_audit)

    p_trend = sub.add_parser("trend", help="Afficher l'historique des scores.")
    p_trend.set_defaults(func=cmd_trend)

    p_report = sub.add_parser("report", help="Générer un rapport d'audit.")
    p_report.add_argument("config", help="Fichier .conf à auditer.")
    p_report.add_argument("--format", default="md",
                          choices=["md", "html", "csv", "json"],
                          help="Format du rapport (défaut : md).")
    p_report.add_argument("--severity", default=None,
                          choices=["critical", "high", "medium", "low"],
                          help="Ne lister que les règles de cette gravité "
                               "(le score reste le score global).")
    p_report.add_argument("--output", default=None,
                          help="Fichier de sortie (sinon, affiché).")
    p_report.add_argument("--profile", default=None,
                          help="Profil : 'trial' classe en NA les règles trial_na.")
    p_report.add_argument("--rules", default="rules/fortiaudit.yml",
                          help="Fichier YAML des règles (défaut : rules/fortiaudit.yml).")
    p_report.set_defaults(func=cmd_report)

    p_doc = sub.add_parser("doc", help="Générer la documentation.")
    p_doc.add_argument("config", help="Fichier .conf à documenter.")
    p_doc.add_argument("--out", default="docs",
                       help="Dossier de sortie (défaut : docs).")
    p_doc.add_argument("--profile", default=None,
                       help="Profil : 'trial' classe en NA les règles trial_na.")
    p_doc.add_argument("--rules", default="rules/fortiaudit.yml",
                       help="Fichier YAML des règles (défaut : rules/fortiaudit.yml).")
    p_doc.set_defaults(func=cmd_doc)

    p_explain = sub.add_parser("explain", help="Expliquer un résultat (IA).")
    p_explain.add_argument("finding", help="Identifiant du résultat, ex. FA-002.")
    p_explain.set_defaults(func=cmd_explain)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
