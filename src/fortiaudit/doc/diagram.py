"""Schéma réseau Mermaid généré depuis la configuration (semaine 7).

Le schéma montre les interfaces reliées au FortiGate, et les flux
des politiques : une flèche par politique activée, de l'interface
source vers l'interface destination, avec le nom de la politique
et ses services. Les politiques accept ont une flèche pleine,
les politiques deny une flèche en pointillés (le flux est bloqué).

Les noms sont désinfectés : un nom d'objet avec un caractère
spécial ne doit jamais casser le schéma. Les identifiants de
nœuds ne gardent que lettres, chiffres et tirets bas ; les
étiquettes échappent les guillemets et les barres verticales.
"""
import re


def _noeud(nom, pris):
    """Identifiant Mermaid sûr pour un nom, unique dans le schéma."""
    base = re.sub(r"\W", "_", nom)
    if not base or base[0].isdigit():
        base = "n_" + base
    ident = base
    compteur = 2
    while ident in pris:
        ident = f"{base}_{compteur}"
        compteur += 1
    pris.add(ident)
    return ident


def _etiquette(texte):
    """Étiquette Mermaid sûre : sans guillemet ni barre verticale."""
    return texte.replace('"', "'").replace("|", "/").replace("\n", " ")


def mermaid(cfg):
    """Schéma Mermaid (flowchart) des interfaces et des politiques.

    Reprend la fonction du cahier (interfaces reliées au FortiGate)
    et l'étend aux politiques : une flèche par politique activée.
    """
    lignes = ["flowchart LR", "    FGT((FortiGate))"]
    pris = {"FGT"}
    noeuds = {}
    for nom, itf in cfg.get("system interface", {}).items():
        ident = _noeud(nom, pris)
        noeuds[nom] = ident
        ip = (itf.get("ip") or ["DHCP"])[0]
        role = (itf.get("role") or ["sans rôle"])[0]
        lignes.append(f'    {ident}["{_etiquette(nom)} : {_etiquette(role)}'
                      f'<br/>{_etiquette(ip)}"] --- FGT')
    for pid, p in cfg.get("firewall policy", {}).items():
        if p.get("status") == ["disable"]:
            continue
        nom = (p.get("name") or [pid])[0]
        services = ", ".join(p.get("service", ["ALL"]))
        action = (p.get("action") or ["deny"])[0]
        for src in p.get("srcintf", []):
            for dst in p.get("dstintf", []):
                if src not in noeuds or dst not in noeuds:
                    continue
                fleche = "-->" if action == "accept" else "-.->"
                etiquette = _etiquette(f"{nom} : {services} ({action})")
                lignes.append(f'    {noeuds[src]} {fleche}|"{etiquette}"| '
                              f"{noeuds[dst]}")
    return "\n".join(lignes)
