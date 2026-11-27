"""Rapports d'audit (semaine 6).

render(results, score, header, format='md', severity=None) produit
le rapport dans le format demandé : Markdown, HTML, CSV ou JSON.
Le HTML est généré en Python pur, sans dépendance : le CSS est
embarqué, et TOUTES les valeurs affichées (titres, éléments,
remédiations, version FortiOS) sont échappées avec html.escape —
un nom d'objet contenant du HTML ne doit jamais être interprété
par le navigateur.

Le filtre severity ne filtre que les règles listées dans le
rapport : le score affiché reste le score global, calculé sur
toutes les règles.
"""
import csv
import html
import io
import json

FORMATS = ('md', 'html', 'csv', 'json')
SEVERITIES = ('critical', 'high', 'medium', 'low')
SEVERITY_LABELS = {'critical': 'Critique', 'high': 'Haute',
                   'medium': 'Moyenne', 'low': 'Basse'}
STATUTS = ('PASS', 'FAIL', 'NA', 'MANUAL')


def _resume(results):
    """Nombre de résultats par statut."""
    return {s: sum(1 for r in results if r.status == s) for s in STATUTS}


def _filtrer(results, severity):
    """Les résultats à lister (toutes les règles, ou une gravité)."""
    if severity is None:
        return list(results)
    return [r for r in results if r.severity == severity]


def _titre_fortios(header):
    """« FortiOS 8.0.1 (build 0245, FGVMK6) » ou « inconnue »."""
    if not header:
        return 'inconnue'
    version = header.get('version', '?')
    build = header.get('build', '?')
    modele = header.get('model', '?')
    return f'FortiOS {version} (build {build}, {modele})'


def _score_texte(score):
    """« 92.3 % » ou « non calculable »."""
    return f'{score} %' if score is not None else 'non calculable'


def render(results, score, header, format='md', severity=None):
    """Produit le rapport dans le format demandé.

    results : liste de Result (audit.py), score : le score global
    (ou None), header : dictionnaire de read_header (parser.py),
    format : 'md', 'html', 'csv' ou 'json', severity : None ou une
    gravité ('critical', 'high', 'medium', 'low') pour ne lister
    que ces règles. Le score affiché reste le score global.
    """
    if format not in FORMATS:
        raise ValueError(
            f"format inconnu : {format} (attendu : md, html, csv ou json)")
    if severity is not None and severity not in SEVERITIES:
        raise ValueError(
            f"gravité inconnue : {severity} "
            "(attendu : critical, high, medium ou low)")
    affichees = _filtrer(results, severity)
    if format == 'md':
        return _render_md(affichees, score, header, severity)
    if format == 'html':
        return _render_html(affichees, score, header, severity)
    if format == 'csv':
        return _render_csv(affichees)
    return _render_json(affichees, score, header, severity)


def _render_md(results, score, header, severity):
    """Rapport Markdown (humains, lisible tel quel)."""
    lignes = ['# Rapport d\'audit FortiAudit', '',
              f'**Version :** {_titre_fortios(header)}',
              f'**Score de conformité : {_score_texte(score)}**', '']
    resume = _resume(results)
    lignes.append('**Résumé :** ' + ', '.join(
        f'{resume[s]} {s}' for s in STATUTS) + f' (sur {len(results)} règles)')
    if severity is not None:
        lignes.append('')
        lignes.append(f'Filtre : seules les règles de gravité '
                      f'{SEVERITY_LABELS[severity]} sont listées '
                      f'(le score reste le score global).')
    lignes += ['', '## Résultats', '',
               '| Règle | Titre | Gravité | Statut | Éléments |',
               '|---|---|---|---|---|']
    for r in results:
        elements = ', '.join(str(i) for i in r.items) or '-'
        lignes.append(f'| {r.rule_id} | {r.title} | '
                      f'{SEVERITY_LABELS[r.severity]} | {r.status} | '
                      f'{elements} |')
    echecs = [r for r in results if r.status == 'FAIL']
    if echecs:
        lignes += ['', '## À corriger', '']
        for r in echecs:
            elements = ', '.join(str(i) for i in r.items)
            lignes.append(f'- [{SEVERITY_LABELS[r.severity]}] {r.rule_id} : '
                          f'{r.title} ({elements})')
            if r.remediation:
                lignes.append(f'  → {r.remediation}')
    lignes.append('')
    return '\n'.join(lignes)


CSS = """
body { font-family: sans-serif; margin: 2em auto; max-width: 900px;
       padding: 0 1em; color: #222; }
h1 { border-bottom: 2px solid #212248; padding-bottom: 0.3em; }
.score { font-size: 1.4em; font-weight: bold; }
table { border-collapse: collapse; width: 100%; margin: 1em 0; }
th, td { border: 1px solid #ccc; padding: 0.4em 0.6em; text-align: left; }
th { background: #212248; color: #fff; }
tr.FAIL td { background: #fdecea; }
tr.PASS td { background: #eaf7ea; }
tr.NA td, tr.MANUAL td { background: #f5f5f5; }
.remediation { color: #555; }
"""


def _render_html(results, score, header, severity):
    """Rapport HTML autonome (CSS embarqué, valeurs échappées)."""
    resume = _resume(results)
    parties = ['<!DOCTYPE html>',
               '<html lang="fr">',
               '<head><meta charset="utf-8">',
               '<title>Rapport d\'audit FortiAudit</title>',
               f'<style>{CSS}</style></head>',
               '<body>',
               '<h1>Rapport d\'audit FortiAudit</h1>',
               f'<p><strong>Version :</strong> '
               f'{html.escape(_titre_fortios(header))}</p>',
               f'<p class="score">Score de conformité : '
               f'{html.escape(_score_texte(score))}</p>',
               '<p><strong>Résumé :</strong> ' + ', '.join(
                   f'{resume[s]} {html.escape(s)}' for s in STATUTS)
               + f' (sur {len(results)} règles)</p>']
    if severity is not None:
        parties.append(f'<p>Filtre : seules les règles de gravité '
                       f'{html.escape(SEVERITY_LABELS[severity])} sont '
                       f'listées (le score reste le score global).</p>')
    parties += ['<h2>Résultats</h2>',
                '<table>',
                '<tr><th>Règle</th><th>Titre</th><th>Gravité</th>'
                '<th>Statut</th><th>Éléments</th></tr>']
    for r in results:
        elements = ', '.join(str(i) for i in r.items) or '-'
        parties.append(
            f'<tr class="{html.escape(r.status)}">'
            f'<td>{html.escape(r.rule_id)}</td>'
            f'<td>{html.escape(r.title)}</td>'
            f'<td>{html.escape(SEVERITY_LABELS[r.severity])}</td>'
            f'<td>{html.escape(r.status)}</td>'
            f'<td>{html.escape(elements)}</td></tr>')
    parties.append('</table>')
    echecs = [r for r in results if r.status == 'FAIL']
    if echecs:
        parties.append('<h2>À corriger</h2><ul>')
        for r in echecs:
            elements = ', '.join(str(i) for i in r.items)
            parties.append(
                f'<li><strong>[{html.escape(SEVERITY_LABELS[r.severity])}] '
                f'{html.escape(r.rule_id)} : {html.escape(r.title)} '
                f'({html.escape(elements)})</strong>')
            if r.remediation:
                parties.append(f'<br><span class="remediation">→ '
                               f'{html.escape(r.remediation)}</span>')
            parties.append('</li>')
        parties.append('</ul>')
    parties += ['</body>', '</html>', '']
    return '\n'.join(parties)


def _render_csv(results):
    """Rapport CSV (tableur : une ligne par règle)."""
    sortie = io.StringIO()
    ecrivain = csv.writer(sortie, lineterminator='\n')
    ecrivain.writerow(['rule_id', 'title', 'severity', 'status',
                       'items', 'remediation'])
    for r in results:
        ecrivain.writerow([r.rule_id, r.title, r.severity, r.status,
                           '; '.join(str(i) for i in r.items),
                           r.remediation])
    return sortie.getvalue()


def _render_json(results, score, header, severity):
    """Rapport JSON (machines, réutilisable par d'autres outils)."""
    return json.dumps({
        'fortios': header,
        'score': score,
        'resume': _resume(results),
        'filtre_severite': severity,
        'resultats': [
            {'rule_id': r.rule_id, 'title': r.title,
             'severity': r.severity, 'status': r.status,
             'items': list(r.items), 'remediation': r.remediation}
            for r in results],
    }, indent=2, ensure_ascii=False) + '\n'
