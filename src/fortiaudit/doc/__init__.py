"""Documentation automatique HLD/LLD (semaine 7).

À partir de la seule configuration (le dictionnaire du parseur),
on produit le document technique du FortiGate : une vue
d'ensemble (HLD : à quoi sert l'équipement, quelles zones il
sépare, quels flux il autorise, un schéma réseau) et les détails
(LLD : tables des interfaces, des routes, des politiques, des
objets, des administrateurs, journalisation, SNMP, NTP), plus
les résultats de l'audit et le périmètre audité.

Les deux sorties (Markdown et HTML) sont rendues par des modèles
Jinja2 sur les mêmes données. Le Markdown embarque le schéma en
bloc ```mermaid (GitHub l'affiche) ; le HTML embarque le même
schéma en <pre> (pas de JavaScript externe) et son CSS.

Le programme ne modifie jamais le pare-feu : il lit un fichier
de configuration et écrit deux fichiers. La documentation
repasse par le masquage (redact) avant d'être écrite.
"""
from datetime import date as _date
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from fortiaudit import __version__
from fortiaudit.doc.diagram import mermaid
from fortiaudit.doc.redact import redact
from fortiaudit.models import get_admins, get_interfaces, get_policies, \
    get_routes
from fortiaudit.parser import read_header

_TEMPLATES = Path(__file__).parent.parent / "templates"
_PROFILS_SECURITE = ("ips-sensor", "av-profile", "webfilter-profile",
                     "dnsfilter-profile", "application-list")

_ENVIRONNEMENTS = {}


def _premier(valeurs, defaut=""):
    """Première valeur d'une liste, ou le défaut si la liste est vide."""
    return valeurs[0] if valeurs else defaut


def md_cell(valeur):
    """Valeur sûre pour une cellule de tableau Markdown.

    Un nom d'objet avec une barre verticale casserait le tableau :
    on la remplace par une barre oblique, et on retire les
    retours à la ligne.
    """
    return str(valeur).replace("|", "/").replace("\n", " ") \
        .replace("\r", " ").strip()


def _pluriel(n, singulier, pluriel):
    """« politique » ou « politiques » selon le nombre."""
    return singulier if n == 1 else pluriel


def _environnement(format):
    """Environnement Jinja2 pour un format (avec échappement HTML)."""
    if format not in _ENVIRONNEMENTS:
        env = Environment(
            loader=FileSystemLoader(str(_TEMPLATES)),
            autoescape=(format == "html"),
            # Sans ces deux options, chaque balise {% %} laisse
            # une ligne vide dans le document généré.
            trim_blocks=True, lstrip_blocks=True,
            # Sans celle-ci, Jinja2 retire le retour à la ligne
            # final de chaque modèle, et les sections se collent.
            keep_trailing_newline=True)
        env.filters["cell"] = md_cell
        env.filters["pluriel"] = _pluriel
        _ENVIRONNEMENTS[format] = env
    return _ENVIRONNEMENTS[format]


def _zones(interfaces):
    """Les zones du HLD : les interfaces regroupées par rôle."""
    regroupees = {}
    for i in interfaces:
        regroupees.setdefault(i["role"], []).append(i["nom"])
    return [{"role": role, "interfaces": noms}
            for role, noms in regroupees.items()]


def _flux(politiques):
    """Les flux principaux du HLD : une ligne par (source, destination, services)."""
    vus = set()
    flux = []
    for p in politiques:
        if p["action"] != "accept":
            continue
        cle = (p["srcintf"], p["dstintf"], p["service"])
        if cle in vus:
            continue
        vus.add(cle)
        flux.append({"source": p["srcintf"] or "—",
                     "destination": p["dstintf"] or "—",
                     "services": p["service"] or "—",
                     "exemple": p["nom"]})
    return flux


def build_context(cfg, texte, resultats=None, s=None, date=None):
    """Le dictionnaire de données commun aux deux sorties.

    resultats et s viennent de l'audit (audit.run et audit.score) :
    sans eux, la section d'audit dit simplement qu'il n'a pas
    été réalisé. La date est injectable pour que le test du
    fichier de référence soit déterministe.
    """
    header = read_header(texte)
    global_cfg = cfg.get("system global", {})

    interfaces = []
    for itf in get_interfaces(cfg):
        interfaces.append({
            "nom": itf.name,
            "ip": _premier(itf.ip, "DHCP"),
            "masque": itf.ip[1] if len(itf.ip) > 1 else "",
            "role": itf.role or "sans rôle",
            "mode": itf.mode or "—",
            "allowaccess": ", ".join(itf.allowaccess) or "aucun",
        })

    routes = [{"id": r.id, "dst": " ".join(r.dst),
               "device": r.device or "—", "gateway": r.gateway or "—"}
              for r in get_routes(cfg)]

    politiques = []
    for p in get_policies(cfg):
        brut = cfg.get("firewall policy", {}).get(p.id, {})
        profils = [champ for champ in _PROFILS_SECURITE if brut.get(champ)]
        politiques.append({
            "id": p.id,
            "nom": p.name or "—",
            "srcintf": ", ".join(brut.get("srcintf", [])),
            "dstintf": ", ".join(brut.get("dstintf", [])),
            "srcaddr": ", ".join(p.srcaddr),
            "dstaddr": ", ".join(p.dstaddr),
            "service": ", ".join(p.service),
            "action": p.action,
            "horaire": _premier(brut.get("schedule", []), "always"),
            "journalisation": _premier(brut.get("logtraffic", []), "—"),
            "nat": "oui" if brut.get("nat") == ["enable"] else "non",
            "profils": ", ".join(profils) or "aucun",
        })

    objets = []
    for nom, o in cfg.get("firewall address", {}).items():
        if o.get("subnet"):
            genre, valeur = "sous-réseau", " ".join(o["subnet"])
        elif o.get("fqdn"):
            genre, valeur = "nom de domaine", _premier(o["fqdn"])
        elif o.get("start-ip"):
            genre = "plage"
            valeur = (f"{_premier(o['start-ip'])} - "
                      f"{_premier(o['end-ip'])}")
        else:
            genre, valeur = "—", "—"
        objets.append({"nom": nom, "type": genre, "valeur": valeur})
    groupes = [{"nom": nom, "membres": ", ".join(g.get("member", []))}
               for nom, g in cfg.get("firewall addrgrp", {}).items()]

    admins = [{"nom": a.name, "profil": a.accprofile or "—",
               "trusthost1": " ".join(a.trusthost1) or "aucun"}
              for a in get_admins(cfg)]

    syslog = cfg.get("log syslogd setting", {})
    snmp_utilisateurs = [
        {"nom": nom,
         "niveau": _premier(u.get("security-level", []), "—"),
         "auth": _premier(u.get("auth-proto", []), "—"),
         "priv": _premier(u.get("priv-proto", []), "—")}
        for nom, u in cfg.get("system snmp user", {}).items()]

    if resultats is None:
        audit = None
    else:
        resume = {statut: sum(1 for r in resultats if r.status == statut)
                  for statut in ("PASS", "FAIL", "NA", "MANUAL")}
        audit = {
            "score": s,
            "resume": resume,
            "reussies": resume["PASS"],
            "scorees": resume["PASS"] + resume["FAIL"],
            "echecs": [{"rule_id": r.rule_id, "titre": r.title,
                        "gravite": r.severity,
                        "elements": ", ".join(str(i) for i in r.items),
                        "remediation": r.remediation}
                       for r in resultats if r.status == "FAIL"],
            "resultats": [{"rule_id": r.rule_id, "titre": r.title,
                           "gravite": r.severity, "statut": r.status,
                           "elements": ", ".join(str(i) for i in r.items)
                           or "—"}
                          for r in resultats],
        }

    return {
        "nom": _premier(global_cfg.get("hostname", []), "FortiGate"),
        "version": header.get("version", "?"),
        "build": header.get("build", "?"),
        "modele": header.get("model", "?"),
        "date": date or _date.today().isoformat(),
        "version_outil": __version__,
        "interfaces": interfaces,
        "routes": routes,
        "politiques": politiques,
        "objets": objets,
        "groupes": groupes,
        "admins": admins,
        "global": {
            "admintimeout": _premier(global_cfg.get("admintimeout", []), "—"),
            "redirection": _premier(
                global_cfg.get("admin-https-redirect", []), "—"),
            "banniere": _premier(
                global_cfg.get("pre-login-banner", []), "—"),
            "verrouillage_seuil": _premier(
                global_cfg.get("admin-lockout-threshold", []), "—"),
            "verrouillage_duree": _premier(
                global_cfg.get("admin-lockout-duration", []), "—"),
            "tls": ", ".join(
                global_cfg.get("admin-https-ssl-versions", [])) or "—",
            "chiffrement_fort": _premier(
                global_cfg.get("strong-crypto", []), "—"),
        },
        "journalisation": {
            "syslog_statut": _premier(syslog.get("status", []), "—"),
            "syslog_serveur": _premier(syslog.get("server", []), "—"),
            "refus_implicite": _premier(
                cfg.get("log setting", {}).get("fwpolicy-implicit-log", []),
                "—"),
        },
        "snmp": {
            "statut": _premier(
                cfg.get("system snmp sysinfo", {}).get("status", []), "—"),
            "communautes": sorted(cfg.get("system snmp community", {})),
            "utilisateurs": snmp_utilisateurs,
        },
        "ntp": {
            "actif": _premier(
                cfg.get("system ntp", {}).get("ntpsync", []), "—"),
            "serveurs": ", ".join(
                cfg.get("system ntp", {}).get("server", [])) or "—",
        },
        "dns": {
            "primaire": _premier(
                cfg.get("system dns", {}).get("primary", []), "—"),
            "secondaire": _premier(
                cfg.get("system dns", {}).get("secondary", []), "—"),
        },
        "audit": audit,
        "perimetre": {
            "politiques": [p["id"] for p in politiques],
            "interfaces": [i["nom"] for i in interfaces],
            "objets": [o["nom"] for o in objets]
                      + [g["nom"] for g in groupes],
            "non_couvert_na": [r.rule_id for r in (resultats or [])
                               if r.status == "NA"],
            "non_couvert_manual": [r.rule_id for r in (resultats or [])
                                   if r.status == "MANUAL"],
        },
        "zones": _zones(interfaces),
        "flux": _flux(politiques),
        "diagram": mermaid(cfg),
    }


def render_doc(cfg, texte, resultats=None, s=None, date=None, format="md"):
    """Rend la documentation en Markdown ou en HTML, masquée.

    Le texte rendu repasse par le masquage avant d'être renvoyé :
    aucun secret ne sort, même si la configuration en contenait un.
    """
    if format not in ("md", "html"):
        raise ValueError(
            f"format inconnu : {format} (attendu : md, html)")
    contexte = build_context(cfg, texte, resultats, s, date)
    gabarit = "doc.md.j2" if format == "md" else "doc.html.j2"
    rendu = _environnement(format).get_template(gabarit).render(contexte)
    return redact(rendu)


def write_doc(cfg, texte, resultats, s, dossier, date=None):
    """Écrit doc.md et doc.html dans le dossier, et renvoie leurs chemins."""
    dossier = Path(dossier)
    dossier.mkdir(parents=True, exist_ok=True)
    md = dossier / "doc.md"
    html = dossier / "doc.html"
    md.write_text(render_doc(cfg, texte, resultats, s, date, format="md"),
                  encoding="utf-8")
    html.write_text(render_doc(cfg, texte, resultats, s, date, format="html"),
                    encoding="utf-8")
    return md, html
