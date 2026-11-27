"""Moteur d'audit (semaines 5 et 6).

Chaque règle est une petite fonction qui reçoit la configuration
analysée (le dictionnaire du parseur, valeurs = listes) et renvoie
un statut (PASS, FAIL, NA ou MANUAL) et la liste des éléments en
cause. Le décorateur @check l'enregistre sous un nom, et le fichier
YAML des règles dit quelles règles lancer.

Le score est pondéré : critique 10, haute 6, moyenne 3, basse 1.
25 règles : FA-001 à FA-010 (semaine 5), FA-011 à FA-025 (semaine 6).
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


# ------------------------------------------------------- nouvelles règles (semaine 6)

@check('http_https_redirect')
def http_https_redirect(cfg):
    """FA-011 — redirection HTTP vers HTTPS activée (CIS 2.4.7).

    Une tentative d'administration en HTTP doit être renvoyée vers
    HTTPS, sinon le mot de passe part en clair. La recommandation
    CIS 2.4.7 documente ce paramètre : par défaut, la redirection
    est activée ; sa remédiation la désactive quand on change le
    port 80, pour ne pas laisser le port 80 à l'écoute.
    """
    valeur = cfg.get('system global', {}).get('admin-https-redirect')
    if valeur is None:                        # absent : on ne devine pas
        return 'MANUAL', ['valeur absente : utilise show full-configuration']
    return ('PASS' if valeur == ['enable'] else 'FAIL'), []


@check('login_banner')
def login_banner(cfg):
    """FA-012 — bannière de connexion activée (CIS 2.1.1).

    La bannière de pré-connexion prévient que l'accès est réservé
    et surveillé : elle protège juridiquement en cas d'accès non
    autorisé. Par défaut, elle est désactivée.
    """
    valeur = cfg.get('system global', {}).get('pre-login-banner')
    if valeur is None:                        # absent : on ne devine pas
        return 'MANUAL', ['valeur absente : utilise show full-configuration']
    return ('PASS' if valeur == ['enable'] else 'FAIL'), []


@check('admin_lockout')
def admin_lockout(cfg):
    """FA-013 — verrouillage après échecs de connexion (CIS 2.2.2).

    Après 3 échecs, le compte est verrouillé 900 secondes : sans
    cela, une attaque par force brute peut essayer indéfiniment.
    """
    global_ = cfg.get('system global', {})
    seuil = global_.get('admin-lockout-threshold')
    duree = global_.get('admin-lockout-duration')
    if seuil is None or duree is None:        # absent : on ne devine pas
        return 'MANUAL', ['valeur absente : utilise show full-configuration']
    problemes = []
    try:
        s = int(seuil[0])
    except (ValueError, IndexError):
        problemes.append(
            f"seuil non numérique : {seuil[0] if seuil else ''}")
    else:
        if s > 3:
            problemes.append(f"seuil : {s} (attendu : 3 ou moins)")
    try:
        d = int(duree[0])
    except (ValueError, IndexError):
        problemes.append(
            f"durée non numérique : {duree[0] if duree else ''}")
    else:
        if d > 900:
            problemes.append(f"durée : {d} (attendu : 900 ou moins)")
    return ('FAIL' if problemes else 'PASS'), problemes


@check('min_tls_version')
def min_tls_version(cfg):
    """FA-014 — version TLS minimale pour l'administration (CIS 2.1.10).

    Seul TLS 1.3 est accepté pour la GUI d'administration : les
    anciennes versions ont des faiblesses connues. Si le paramètre
    n'existe pas dans la configuration, la règle rend MANUAL :
    on décidera avec le vrai export si on la garde (le cahier
    signale qu'elle dépend du chiffrement faible de la VM).
    """
    valeur = cfg.get('system global', {}).get('admin-https-ssl-versions')
    if valeur is None:                        # absent : on ne devine pas
        return 'MANUAL', ['valeur absente : utilise show full-configuration']
    if valeur == ['tlsv1-3']:
        return 'PASS', []
    return 'FAIL', valeur


@check('strong_crypto')
def strong_crypto(cfg):
    """FA-015 — chiffrement fort activé (CIS 2.1.9).

    Le chiffrement fort n'autorise que des algorithmes robustes.
    La licence d'essai impose le chiffrement faible : la règle
    est marquée trial_na et devient NA sous le profil trial.
    """
    valeur = cfg.get('system global', {}).get('strong-crypto')
    if valeur is None:                        # absent : on ne devine pas
        return 'MANUAL', ['valeur absente : utilise show full-configuration']
    return ('PASS' if valeur == ['enable'] else 'FAIL'), []


@check('snmpv3_auth_priv')
def snmpv3_auth_priv(cfg):
    """FA-016 — SNMPv3 avec authentification et chiffrement (CIS 2.3.1).

    Le CIS exige au moins un utilisateur SNMPv3, avec un niveau
    auth-priv (authentification et chiffrement), un protocole
    d'authentification de la famille SHA et un protocole de
    chiffrement de la famille AES. MD5 et DES sont refusés.
    """
    users = cfg.get('system snmp user', {})
    faibles = []
    for nom, u in users.items():
        auth = u.get('auth-proto')
        priv = u.get('priv-proto')
        if (u.get('security-level') == ['auth-priv']
                and auth and auth[0] in ('sha1', 'sha224', 'sha256',
                                         'sha384', 'sha512')
                and priv and priv[0] in ('aes128', 'aes192', 'aes256')):
            return 'PASS', []
        faibles.append(nom)
    if not users:
        return 'FAIL', ['aucun utilisateur SNMPv3']
    return 'FAIL', sorted(faibles)


@check('duplicate_policies')
def duplicate_policies(cfg):
    """FA-017 — politiques en double (ANSSI, nettoyage des politiques).

    Deux politiques identiques (mêmes interfaces, adresses, service,
    action et horaire) compliquent la lecture sans rien apporter :
    c'est le premier nettoyage à faire, selon la note de l'ANSSI
    sur le nettoyage des politiques de pare-feu (2016).
    """
    policies = cfg.get('firewall policy', {})
    groupes = {}
    for pid, p in policies.items():
        cle = (
            tuple(sorted(p.get('srcintf', []))),
            tuple(sorted(p.get('dstintf', []))),
            tuple(sorted(p.get('srcaddr', []))),
            tuple(sorted(p.get('dstaddr', []))),
            tuple(sorted(p.get('service', []))),
            tuple(p.get('action', [])),
            tuple(p.get('schedule', [])),
        )
        groupes.setdefault(cle, []).append(pid)
    doublons = [pid for ids in groupes.values() if len(ids) > 1
                for pid in ids]
    return ('FAIL' if doublons else 'PASS'), doublons


def _couvre_liste(x, y):
    """Vrai si tout ce que y accepte, x l'accepte aussi.

    'all' (ou 'ALL' pour les services) couvre toutes les valeurs.
    """
    x_min = [v.lower() for v in x]
    return all(v.lower() in x_min or 'all' in x_min for v in y)


@check('shadowed_policies')
def shadowed_policies(cfg):
    """FA-018 — politique masquée par une politique plus large (ANSSI).

    Une politique placée après une politique plus large qui couvre
    tout son trafic n'est jamais atteinte : elle est morte, il faut
    la supprimer ou la déplacer. Les politiques désactivées ne sont
    pas comptées : elles sont déjà mortes par définition. Un champ
    absent vaut 'all' (la valeur par défaut de FortiOS).
    """
    policies = cfg.get('firewall policy', {})
    ordre = list(policies)
    masquees = []
    for j, pid_b in enumerate(ordre):
        b = policies[pid_b]
        if b.get('status') == ['disable']:
            continue
        for pid_a in ordre[:j]:
            a = policies[pid_a]
            if a.get('status') == ['disable']:
                continue
            if not (a.get('srcintf') and a.get('srcintf') == b.get('srcintf')
                    and a.get('dstintf')
                    and a.get('dstintf') == b.get('dstintf')):
                continue
            plus_large = False
            couvre_tout = True
            for champ in ('srcaddr', 'dstaddr', 'service'):
                x = a.get(champ, ['all'])
                y = b.get(champ, ['all'])
                if not _couvre_liste(x, y):
                    couvre_tout = False
                    break
                # Plus large si a couvre strictement plus que b : a
                # accepte des valeurs que b n'accepte pas (y compris
                # via 'all', qui couvre tout).
                if set(v.lower() for v in y) != set(v.lower() for v in x):
                    plus_large = True
            if couvre_tout and plus_large:
                masquees.append(pid_b)
                break
    return ('FAIL' if masquees else 'PASS'), masquees


@check('unused_address_objects')
def unused_address_objects(cfg):
    """FA-019 — objets d'adresse jamais utilisés (ANSSI).

    Un objet d'adresse qui n'apparaît dans aucune politique (ni
    directement, ni comme membre d'un groupe utilisé) est un reste
    à nettoyer. Limite connue : les autres usages (VIP, routes)
    ne sont pas comptés ici.
    """
    adresses = cfg.get('firewall address', {})
    groupes = cfg.get('firewall addrgrp', {})
    utilises = set()
    for p in cfg.get('firewall policy', {}).values():
        utilises.update(p.get('srcaddr', []))
        utilises.update(p.get('dstaddr', []))
    for g in groupes.values():
        utilises.update(g.get('member', []))
    inutilises = [nom for nom in adresses if nom not in utilises]
    inutilises += [nom for nom in groupes if nom not in utilises]
    return ('FAIL' if inutilises else 'PASS'), sorted(inutilises)


PROFILS_SECURITE = ('ips-sensor', 'av-profile', 'webfilter-profile',
                    'dnsfilter-profile', 'application-list')


@check('accept_policies_with_security_profiles')
def accept_policies_with_security_profiles(cfg):
    """FA-020 — politiques accept avec profils de sécurité
    (CIS 4.1.2, 4.2.2, 4.5.4).

    Chaque politique accept doit avoir au moins un profil de
    sécurité : IPS (4.1.2), antivirus (4.2.2) ou contrôle
    d'applications (4.5.4), ou un filtrage web ou DNS. Sans
    profil, le trafic passe sans inspection. Les profils
    dépendent de FortiGuard : la règle est marquée trial_na.
    """
    policies = cfg.get('firewall policy', {})
    sans_profil = [pid for pid, p in policies.items()
                   if p.get('action') == ['accept']
                   and not any(p.get(champ)
                               for champ in PROFILS_SECURITE)]
    return ('FAIL' if sans_profil else 'PASS'), sans_profil


@check('implicit_deny_logged')
def implicit_deny_logged(cfg):
    """FA-021 — journalisation du refus implicite (ANSSI).

    Le trafic refusé par la règle implicite doit être journalisé,
    sinon on ne voit jamais les tentatives bloquées. Le réglage
    est fwpolicy-implicit-log dans 'config log setting'.
    """
    valeur = cfg.get('log setting', {}).get('fwpolicy-implicit-log')
    if valeur is None:                        # absent : on ne devine pas
        return 'MANUAL', ['valeur absente : utilise show full-configuration']
    return ('PASS' if valeur == ['enable'] else 'FAIL'), []


SERVICES_GESTION = ('ping', 'https', 'http', 'ssh', 'telnet', 'snmp',
                    'radius-acct')


@check('no_admin_from_wan')
def no_admin_from_wan(cfg):
    """FA-022 — accès d'administration interdit depuis le WAN (CIS 1.3).

    Aucun service de gestion (ping, https, http, ssh, telnet, snmp,
    radius-acct) ne doit être ouvert sur l'interface WAN : c'est
    la plus grande surface d'attaque du pare-feu. Sans interface
    avec le rôle wan, on ne peut pas identifier le WAN : MANUAL.
    """
    interfaces = cfg.get('system interface', {})
    wan = [nom for nom, i in interfaces.items()
           if i.get('role') == ['wan']]
    if not wan:
        return 'MANUAL', ['aucune interface avec le rôle wan']
    exposees = [nom for nom in wan
                if any(s in interfaces[nom].get('allowaccess', [])
                       for s in SERVICES_GESTION)]
    return ('FAIL' if exposees else 'PASS'), exposees


@check('dns_configured')
def dns_configured(cfg):
    """FA-023 — serveurs DNS configurés (CIS 1.1).

    Un serveur DNS de confiance doit être configuré pour résoudre
    les noms. Sans section 'system dns', on ne peut pas savoir si
    l'appareil s'appuie sur le DNS FortiGuard par défaut : MANUAL.
    """
    section = cfg.get('system dns')
    if section is None:
        return 'MANUAL', ['section system dns absente']
    if not section.get('primary'):
        return 'FAIL', ['aucun serveur DNS primaire configuré']
    return 'PASS', []


@check('autoupdate_scheduled')
def autoupdate_scheduled(cfg):
    """FA-024 — mise à jour automatique planifiée (CIS 4.2.1).

    Les définitions antivirus doivent se mettre à jour toutes
    seules (status enable, frequency automatic). La règle touche
    à FortiGuard : elle est marquée trial_na.
    """
    section = cfg.get('system autoupdate schedule')
    if section is None:
        return 'MANUAL', ['section system autoupdate schedule absente']
    statut = section.get('status')
    frequence = section.get('frequency')
    if statut is None or frequence is None:  # absent : on ne devine pas
        return 'MANUAL', ['valeur absente : utilise show full-configuration']
    if statut == ['enable'] and frequence == ['automatic']:
        return 'PASS', []
    problemes = []
    if statut != ['enable']:
        problemes.append(f"statut : {statut[0]} (attendu : enable)")
    if frequence != ['automatic']:
        problemes.append(f"fréquence : {frequence[0]} (attendu : automatic)")
    return 'FAIL', problemes


@check('limited_super_admin')
def limited_super_admin(cfg):
    """FA-025 — nombre limité de comptes super_admin (bonne pratique).

    Le compte super_admin a tous les droits : on le limite à 2
    (l'administrateur principal et un secours), les autres comptes
    reçoivent un profil moins puissant. Choix du projet.
    """
    admins = cfg.get('system admin', {})
    supers = sorted(nom for nom, a in admins.items()
                    if a.get('accprofile') == ['super_admin'])
    if len(supers) > 2:
        return 'FAIL', supers
    return 'PASS', []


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
