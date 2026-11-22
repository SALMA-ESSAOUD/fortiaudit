"""Modèles typés pour la configuration (semaine 4).

Le parseur donne un dictionnaire ; ces classes donnent des objets
simples à lire pour les règles d'audit (semaine 5). Chaque champ
a une valeur par défaut : une clé absente dans la configuration
ne fait pas planter le programme.
"""
from dataclasses import dataclass, field


def _premier(valeurs, defaut=""):
    """Première valeur d'une liste, ou le défaut si la liste est vide."""
    return valeurs[0] if valeurs else defaut


@dataclass
class Policy:
    """Une politique de pare-feu (config firewall policy)."""
    id: str
    name: str = ""
    srcaddr: list = field(default_factory=list)
    dstaddr: list = field(default_factory=list)
    service: list = field(default_factory=list)
    action: str = "deny"


@dataclass
class Interface:
    """Une interface réseau (config system interface)."""
    name: str
    ip: list = field(default_factory=list)
    allowaccess: list = field(default_factory=list)
    role: str = ""
    mode: str = ""


@dataclass
class Route:
    """Une route statique (config router static)."""
    id: str
    dst: list = field(default_factory=list)
    device: str = ""
    gateway: str = ""


@dataclass
class Admin:
    """Un administrateur (config system admin)."""
    name: str
    trusthost1: list = field(default_factory=list)
    accprofile: str = ""


def get_policies(cfg):
    """Toutes les politiques, en objets Policy.

    L'action par défaut est "deny" : c'est ce que fait le FortiGate
    quand aucune action n'est écrite (le refus implicite).
    """
    items = cfg.get("firewall policy", {})
    politiques = []
    for pid, p in items.items():
        politiques.append(Policy(
            id=pid,
            name=_premier(p.get("name", [])),
            srcaddr=p.get("srcaddr", []),
            dstaddr=p.get("dstaddr", []),
            service=p.get("service", []),
            action=_premier(p.get("action", []), "deny"),
        ))
    return politiques


def get_interfaces(cfg):
    """Toutes les interfaces, en objets Interface."""
    items = cfg.get("system interface", {})
    interfaces = []
    for nom, v in items.items():
        interfaces.append(Interface(
            name=nom,
            ip=v.get("ip", []),
            allowaccess=v.get("allowaccess", []),
            role=_premier(v.get("role", [])),
            mode=_premier(v.get("mode", [])),
        ))
    return interfaces


def get_routes(cfg):
    """Toutes les routes statiques, en objets Route."""
    items = cfg.get("router static", {})
    routes = []
    for rid, r in items.items():
        routes.append(Route(
            id=rid,
            dst=r.get("dst", []),
            device=_premier(r.get("device", [])),
            gateway=_premier(r.get("gateway", [])),
        ))
    return routes


def get_admins(cfg):
    """Tous les administrateurs, en objets Admin."""
    items = cfg.get("system admin", {})
    admins = []
    for nom, a in items.items():
        admins.append(Admin(
            name=nom,
            trusthost1=a.get("trusthost1", []),
            accprofile=_premier(a.get("accprofile", [])),
        ))
    return admins
