"""Parseur de configuration FortiGate (semaine 4).

Le parseur transforme le texte d'un fichier .conf en un dictionnaire
Python : chaque bloc `config` ou `edit` devient un dictionnaire, chaque
`set` devient une liste de valeurs. Tout le reste du projet (audit,
documentation) lira ce dictionnaire.

Exemple :
    config system interface
        edit port1
            set ip 192.168.122.228 255.255.255.0
        next
    end

devient :
    {"system interface": {"port1": {"ip": ["192.168.122.228", "255.255.255.0"]}}}

Chaque valeur est une liste, même s'il n'y en a qu'une : c'est volontaire,
parce qu'un réglage comme `service` peut en avoir plusieurs.

Le programme ne modifie jamais le pare-feu : il lit un fichier exporté.
"""
import re
import shlex

HEADER = re.compile(r'config-version=(?P<model>[^-]+)-(?P<version>[\d.]+)-FW-build(?P<build>\d+)')

# Les commandes que le parseur connaît. Toute autre commande est une erreur.
COMMANDES = ("config", "edit", "set", "unset", "next", "end")


def logical_lines(text):
    """Regroupe les valeurs entre guillemets écrites sur plusieurs lignes.

    Une valeur entre guillemets peut être coupée sur deux lignes :
        set comment "première
        deuxième ligne"
    On recolle les lignes tant que le nombre de guillemets est impair
    (la valeur n'est pas encore fermée). Chaque ligne logique est
    renvoyée avec son numéro de ligne de départ, pour que les messages
    d'erreur puissent dire où est le problème dans le fichier.

    Une ligne de commentaire (# ...) n'est jamais recollée : un
    guillemet dans un commentaire ne doit pas avaler la ligne suivante.
    """
    buf = ""
    debut = 0
    for n, raw in enumerate(text.splitlines(), 1):
        if not buf and raw.strip().startswith("#"):
            # Ligne de commentaire seule : on la renvoie telle quelle.
            yield n, raw
            continue
        if not buf:
            debut = n
        buf = buf + "\n" + raw if buf else raw
        if buf.count('"') % 2 == 0:
            yield debut, buf
            buf = ""
    if buf:
        raise ValueError(f"ligne {debut} : guillemet non fermé")


def parse(text):
    """Transforme le texte d'une configuration en dictionnaire.

    On utilise une pile : chaque `config` ou `edit` ouvre un bloc
    (on l'empile), chaque `next` ou `end` le ferme (on le dépile).
    Le bloc du dessus de la pile reçoit les `set`. Un fichier correct
    finit avec une pile vide (il ne reste que la racine).

    Les lignes mal formées lèvent ValueError avec le numéro de ligne :
    set ou unset sans clé, commande inconnue, guillemet non fermé,
    fermeture sans ouverture, bloc non fermé.
    """
    root = {}
    stack = [root]       # pile des dictionnaires (les blocs ouverts)
    ouverts = []         # pile des blocs ouverts : (nom, ligne)
    for n, raw in logical_lines(text):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            words = shlex.split(line)
        except ValueError:
            raise ValueError(f"ligne {n} : guillemets incorrects") from None
        if not words:
            continue
        cmd = words[0]
        if cmd == "config":
            if len(words) < 2:
                raise ValueError(f"ligne {n} : config sans nom de section")
            nom = " ".join(words[1:])
            stack.append(stack[-1].setdefault(nom, {}))
            ouverts.append((nom, n))
        elif cmd == "edit":
            if len(words) < 2:
                raise ValueError(f"ligne {n} : edit sans nom")
            nom = words[1]
            stack.append(stack[-1].setdefault(nom, {}))
            ouverts.append((nom, n))
        elif cmd == "set":
            if len(words) < 2:
                raise ValueError(f"ligne {n} : set sans clé")
            stack[-1][words[1]] = words[2:]
        elif cmd == "unset":
            if len(words) < 2:
                raise ValueError(f"ligne {n} : unset sans clé")
            stack[-1].pop(words[1], None)
        elif cmd in ("next", "end"):
            if len(stack) == 1:
                raise ValueError(f"ligne {n} : fermeture sans ouverture")
            stack.pop()
            ouverts.pop()
        else:
            raise ValueError(f"ligne {n} : commande inconnue : {cmd}")
    if len(stack) != 1:
        nom, ligne = ouverts[-1]
        raise ValueError(f"bloc non fermé : {nom} (ouvert à la ligne {ligne})")
    return root


def read_header(text):
    """Lit l'en-tête de la configuration : modèle, version, build.

    L'en-tête est la première ligne du fichier, par exemple :
        #config-version=FGVMK6-8.0.1-FW-build0245
    On en tire le modèle (FGVMK6), la version (8.0.1) et le build (0245).
    Si l'en-tête est absent, on renvoie un dictionnaire vide.
    """
    m = HEADER.search(text)
    return m.groupdict() if m else {}
