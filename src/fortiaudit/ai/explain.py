"""Commande explain : l'IA explique un constat, après anonymisation
(semaine 8).

Trois règles du cahier, respectées ici :
1. L'IA n'est pas le juge : le score vient des règles, l'IA explique
   après.
2. Anonymisation avant envoi : le prompt ne contient que l'identifiant
   de la règle et la valeur trouvée, anonymisés. Aucune adresse IP,
   aucun nom d'hôte ou d'objet ne part.
3. Aucune confiance dans les commandes proposées : elles sont affichées
   avec « à vérifier dans la documentation » et ne sont jamais
   exécutées.
"""
from fortiaudit.ai import llm
from fortiaudit.ai.anonymize import anonymize, anonymize_names, restore
from fortiaudit.ai.validate import validate

PROMPT = """Tu es un assistant d'audit de pare-feu. Tu ne notes pas : le score est déjà calculé.
Constat : {constat}
Réponds uniquement en JSON avec trois champs texte : explication (en deux phrases simples, pour un débutant), risque (ce qui peut arriver concrètement), correction_cli (commandes FortiOS proposées, elles ne seront pas exécutées)."""


def noms_sensibles(cfg):
    """Noms à ne jamais envoyer : objets, groupes, comptes admin, hôtes.

    On les lit dans la configuration analysée : noms d'objets
    d'adresse, noms de groupes, comptes administrateurs, et toute
    valeur de politique qui ressemble à un nom d'hôte (un domaine).
    """
    noms = {}
    for nom in cfg.get('firewall address', {}):
        noms[nom] = 'OBJ'
    for nom in cfg.get('firewall addrgrp', {}):
        noms[nom] = 'OBJ'
    for nom in cfg.get('system admin', {}):
        noms[nom] = 'ADMIN'
    for politique in cfg.get('firewall policy', {}).values():
        for cle in ('srcaddr', 'dstaddr'):
            for valeur in politique.get(cle, []):
                if '.' in valeur and valeur not in ('all', 'none'):
                    noms.setdefault(valeur, 'HOST')
    return noms


def build_constat(result, cfg):
    """Construit le constat anonymisé envoyé au modèle.

    Ne contient que l'identifiant de la règle, son titre et la valeur
    trouvée, anonymisée : les adresses IP deviennent IP_1, IP_2...,
    les noms d'objets et d'hôtes deviennent OBJ_1, HOST_1... Renvoie
    (constat, mapping) : le mapping reste local et sert à ré-afficher
    les vraies valeurs après la réponse.
    """
    if result.items:
        valeur = '; '.join(str(i) for i in result.items)
    else:
        valeur = 'aucun détail'
    texte = (f"règle {result.rule_id} ({result.title}), "
             f"valeur trouvée : {valeur}")
    texte, mapping_ip = anonymize(texte)
    texte, mapping_noms = anonymize_names(texte, noms_sensibles(cfg))
    return texte, {**mapping_ip, **mapping_noms}


def build_prompt(constat):
    """Le prompt du cahier, avec le constat anonymisé."""
    return PROMPT.format(constat=constat)


def explain_finding(result, cfg, llm_call=None):
    """Explique un constat avec l'IA.

    `llm_call` est la fonction qui envoie le prompt au modèle (par
    défaut, le client Ollama) : elle prend le prompt et renvoie la
    réponse brute. Renvoie le dictionnaire validé, avec les vraies
    valeurs remises à la place des jetons (affichage local).
    Lève LLMError si le modèle est injoignable, ValueError si sa
    réponse n'est pas un JSON valide.
    """
    constat, mapping = build_constat(result, cfg)
    prompt = build_prompt(constat)
    appel = llm_call or llm.chat
    reponse = appel(prompt)
    donnees = validate(reponse)
    return {k: restore(v, mapping) for k, v in donnees.items()}
