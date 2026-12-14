"""Anonymisation avant tout envoi vers un modèle d'IA (semaine 8).

Règle du cahier : aucune adresse IP, aucun nom d'hôte ou d'objet ne
part vers un modèle. On remplace chaque adresse par un jeton (IP_1,
IP_2...) et chaque nom sensible par un jeton (OBJ_1, ADMIN_1,
HOST_1...). La table de correspondance reste locale : elle ne sert
qu'à ré-afficher les vraies valeurs sur la machine, après la réponse.
"""
import re

IP = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
JETON = re.compile(r'(?:IP|OBJ|ADMIN|HOST)_\d+')

# Mots-clés FortiOS, jamais des noms : on ne les touche pas.
NOMS_EXCLUS = {'all', 'none'}


def anonymize(text):
    """Remplace chaque adresse IP par un jeton (cahier, étape 1).

    La même adresse reçoit toujours le même jeton. Renvoie
    (texte anonymisé, mapping {adresse: jeton}).
    """
    mapping = {}

    def repl(m):
        return mapping.setdefault(m.group(0), f'IP_{len(mapping) + 1}')

    return IP.sub(repl, text), mapping


def anonymize_names(text, names):
    """Remplace chaque nom sensible par un jeton (OBJ_1, ADMIN_1...).

    `names` est un dictionnaire {nom: préfixe} : les noms d'objets
    d'adresse et de groupes (OBJ), les comptes administrateurs
    (ADMIN), les noms d'hôtes (HOST). Seuls les noms vraiment
    présents dans le texte reçoivent un jeton, les plus longs
    d'abord, pour ne pas couper un nom qui en contient un autre.
    Renvoie (texte anonymisé, mapping {nom: jeton}).
    """
    presents = [nom for nom in names
                if nom and nom not in NOMS_EXCLUS and nom in text]
    mapping = {}
    compteurs = {}
    for nom in sorted(presents, key=len, reverse=True):
        prefixe = names[nom]
        compteurs[prefixe] = compteurs.get(prefixe, 0) + 1
        mapping[nom] = f'{prefixe}_{compteurs[prefixe]}'
    if not mapping:
        return text, {}
    motif = re.compile('|'.join(
        re.escape(nom) for nom in sorted(mapping, key=len, reverse=True)))
    return motif.sub(lambda m: mapping[m.group(0)], text), mapping


def restore(text, mapping):
    """Remet les vraies valeurs à la place des jetons (affichage local).

    Le motif cherche le jeton complet : IP_10 n'est jamais confondu
    avec IP_1, parce que \\d+ prend tous les chiffres d'un coup. Un
    jeton inconnu (inventé par le modèle) est laissé tel quel.
    """
    reverse = {v: k for k, v in mapping.items()}
    return JETON.sub(lambda m: reverse.get(m.group(0), m.group(0)), text)
