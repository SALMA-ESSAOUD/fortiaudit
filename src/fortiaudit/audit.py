"""Moteur d'audit (semaine 5).

Chaque règle est une petite fonction qui reçoit la configuration
analysée (le dictionnaire du parseur, valeurs = listes) et renvoie
un statut (PASS, FAIL, NA ou MANUAL) et la liste des éléments en
cause. Le décorateur @check l'enregistre sous un nom, et le fichier
YAML des règles dit quelles règles lancer.

Le score est pondéré : critique 10, haute 6, moyenne 3, basse 1.
Score = 100 × (poids des règles réussies) ÷ (poids des règles
réussies et échouées). Les règles NA et MANUAL sont exclues du
calcul. Le juge, c'est le code, jamais l'IA.
"""
from dataclasses import dataclass, field

import yaml

WEIGHTS = {'critical': 10, 'high': 6, 'medium': 3, 'low': 1}
CHECKS = {}


def check(name):
    """Décorateur : enregistre la fonction sous le nom donné."""
    def register(fn):
        CHECKS[name] = fn
        return fn
    return register


@dataclass
class Result:
    """Le résultat d'une règle sur une configuration."""
    rule_id: str
    title: str
    severity: str
    status: str                                      # PASS, FAIL, NA ou MANUAL
    items: list = field(default_factory=list)
    remediation: str = ""


@check('any_any_policy')
def any_any_policy(cfg):
    """FA-001 — aucune politique tout vers tout (ANSSI, lié à CIS 3.2).

    Une politique qui accepte tout, de partout, vers partout, avec
    n'importe quel service, c'est une porte grande ouverte.
    """
    policies = cfg.get('firewall policy', {})
    bad = [pid for pid, p in policies.items()
           if p.get('srcaddr') == ['all'] and p.get('dstaddr') == ['all']
           and p.get('service') == ['ALL'] and p.get('action') == ['accept']]
    return ('FAIL' if bad else 'PASS'), bad


@check('no_cleartext_access')
def no_cleartext_access(cfg):
    """FA-002 — pas de Telnet ni de HTTP sur les interfaces (CIS 2.4.5).

    L'accès d'administration doit être chiffré : HTTP et Telnet
    envoient le mot de passe en clair sur le réseau.
    """
    interfaces = cfg.get('system interface', {})
    bad = [nom for nom, i in interfaces.items()
           if 'http' in i.get('allowaccess', [])
           or 'telnet' in i.get('allowaccess', [])]
    return ('FAIL' if bad else 'PASS'), bad


@check('admin_trusthost')
def admin_trusthost(cfg):
    """FA-003 — chaque compte admin a des hôtes de confiance (CIS 2.4.2).

    Sans hôte de confiance, n'importe quelle machine peut essayer
    de se connecter en administrateur.
    """
    admins = cfg.get('system admin', {})
    bad = [nom for nom, a in admins.items() if not a.get('trusthost1')]
    return ('FAIL' if bad else 'PASS'), bad


@check('password_policy')
def password_policy(cfg):
    """FA-004 — politique de mots de passe activée, 14 caractères minimum (CIS 2.2.1)."""
    section = cfg.get('system password-policy')
    if section is None:
        return 'FAIL', ['section system password-policy absente']
    problemes = []
    statut = section.get('status')
    if statut != ['enable']:
        if not statut:
            problemes.append('statut absent (attendu : enable)')
        else:
            problemes.append(f"statut : {statut[0]} (attendu : enable)")
    longueur = section.get('minimum-length')
    if longueur is None:
        problemes.append('longueur minimale absente (attendu : au moins 14)')
    else:
        try:
            valeur = int(longueur[0])
        except (ValueError, IndexError):
            problemes.append(
                f"longueur minimale non numérique : {longueur[0] if longueur else ''}")
        else:
            if valeur < 14:
                problemes.append(
                    f"longueur minimale : {valeur} (attendu : au moins 14)")
    return ('FAIL' if problemes else 'PASS'), problemes


@check('no_snmp_v1_v2c')
def no_snmp_v1_v2c(cfg):
    """FA-005 — SNMP v1 et v2c absents, préférer v3 (CIS 2.3.1).

    Les communautés v1/v2c s'authentifient avec une simple chaîne
    envoyée en clair. Seul SNMPv3 chiffre et authentifie vraiment.
    """
    communautes = cfg.get('system snmp community', {})
    noms = list(communautes)
    return ('FAIL' if noms else 'PASS'), noms


@check('ntp_enabled')
def ntp_enabled(cfg):
    """FA-006 — NTP activé (CIS 2.1.4).

    Sans horloge synchronisée, les journaux et les certificats
    ont des dates fausses : on ne peut plus reconstituer une attaque.
    """
    value = cfg.get('system ntp', {}).get('ntpsync')
    if value is None:                        # absent : on ne devine pas
        return 'MANUAL', ['valeur absente : utilise show full-configuration']
    return ('PASS' if value == ['enable'] else 'FAIL'), []


@check('syslog_remote')
def syslog_remote(cfg):
    """FA-007 — journaux envoyés à un serveur distant (CIS 7.2.1).

    Si les journaux restent seulement sur le pare-feu, un attaquant
    qui le compromet peut les effacer. Dehors, ils survivent.
    """
    section = cfg.get('log syslogd setting')
    if section is None:
        return 'FAIL', ['section log syslogd setting absente']
    statut = section.get('status')
    if statut != ['enable']:
        if not statut:
            return 'FAIL', ['statut absent (attendu : enable)']
        return 'FAIL', [f"statut : {statut[0]} (attendu : enable)"]
    if not section.get('server'):
        return 'FAIL', ['aucun serveur syslog configuré']
    return 'PASS', []


@check('admin_timeout')
def admin_timeout(cfg):
    """FA-008 — délai d'inactivité administrateur raisonnable (CIS 2.4.4).

    Une session admin oubliée ouverte sur un poste, c'est une
    session admin offerte à qui passe devant l'écran.
    """
    valeur = cfg.get('system global', {}).get('admintimeout')
    if valeur is None:
        return 'MANUAL', ['valeur absente : utilise show full-configuration']
    try:
        delai = int(valeur[0])
    except (ValueError, IndexError):
        return 'FAIL', [f"valeur non numérique : {valeur[0] if valeur else ''}"]
    if delai <= 15:
        return 'PASS', []
    return 'FAIL', [str(delai)]


@check('policies_logged')
def policies_logged(cfg):
    """FA-009 — politiques accept journalisées (CIS 3.4).

    Une politique accept sans journal, c'est du trafic qu'on ne
    verra jamais passer : impossible à enquêter après coup.
    Seules les politiques accept sont vérifiées.
    """
    policies = cfg.get('firewall policy', {})
    bad = [pid for pid, p in policies.items()
           if p.get('action') == ['accept'] and p.get('logtraffic') != ['all']]
    return ('FAIL' if bad else 'PASS'), bad


@check('policies_named_enabled')
def policies_named_enabled(cfg):
    """FA-010 — politiques nommées et activées (lié à CIS 3.1).

    Une politique sans nom ne se retrouve pas, une politique
    désactivée ne sert à rien : les deux doivent être nettoyées.
    """
    policies = cfg.get('firewall policy', {})
    bad = [pid for pid, p in policies.items()
           if p.get('status') == ['disable'] or not p.get('name')]
    return ('FAIL' if bad else 'PASS'), bad


def run(cfg, rules, profile=None):
    """Exécute les règles sur la configuration, dans l'ordre du YAML.

    Le profil 'trial' classe en NA les règles marquées trial_na :
    elles dépendent de fonctions que la licence d'essai n'offre pas.
    """
    results = []
    for r in rules:
        if profile == 'trial' and r.get('trial_na'):
            results.append(Result(r['id'], r['title'], r['severity'], 'NA',
                                  ["limite de la licence d'essai"],
                                  r.get('remediation', '')))
            continue
        status, items = CHECKS[r['check']](cfg)
        results.append(Result(r['id'], r['title'], r['severity'], status,
                              items, r.get('remediation', '')))
    return results


def score(results):
    """Score pondéré en pourcent, ou None si aucune règle n'est scorée.

    Seules les règles PASS et FAIL comptent. NA et MANUAL sont
    exclues du calcul.
    """
    scored = [r for r in results if r.status in ('PASS', 'FAIL')]
    total = sum(WEIGHTS[r.severity] for r in scored)
    ok = sum(WEIGHTS[r.severity] for r in scored if r.status == 'PASS')
    return round(100 * ok / total, 1) if total else None


def load_rules(path):
    """Charge les règles depuis un fichier YAML.

    Erreur claire si le fichier manque, s'il ne contient pas une
    liste de règles, ou si une règle nomme un check inconnu.
    """
    try:
        with open(path, encoding="utf-8") as f:
            rules = yaml.safe_load(f)
    except FileNotFoundError:
        raise FileNotFoundError(f"fichier de règles introuvable : {path}")
    if not isinstance(rules, list):
        raise ValueError(
            f"fichier de règles invalide : {path} "
            "(une liste de règles est attendue)")
    for r in rules:
        if r.get('check') not in CHECKS:
            raise ValueError(
                f"règle {r.get('id', '?')} : check inconnu : {r.get('check')}")
    return rules
