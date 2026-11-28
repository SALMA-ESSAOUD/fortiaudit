"""Masquage des secrets (semaine 7).

La configuration d'entrée est déjà masquée à l'export
(#password_mask=1), mais la documentation repasse par ce filet
de sécurité avant d'être écrite : aucune valeur sensible ne
doit sortir dans un document publié.

On masque les valeurs chiffrées FortiOS (ENC ...) et les valeurs
qui suivent un mot-clé de secret (mot de passe, clé privée...).
Le texte normal n'est pas touché : les titres comme « Politique
de mots de passe » ne contiennent pas ces motifs, et les mots
de passe ne sont jamais repris dans le contexte de la doc.
"""
import re

_MASQUES = [
    # Valeur chiffrée FortiOS : ENC suivi d'un jeton.
    (re.compile(r"ENC\s+\S+"), "ENC ***"),
    # Valeur qui suit un mot-clé de secret (sauf ENC, déjà masqué
    # par le premier motif : sinon on obtiendrait « *** *** »).
    (re.compile(r"(?i)\b(auth-pwd|priv-pwd|password|passwd|psk|private-key)\b"
                r"[ \t]*[:=]?[ \t]*(?!ENC\b)\S+"),
     lambda m: f"{m.group(1)} ***"),
]


def redact(texte):
    """Masque les secrets d'un texte, sans toucher au reste."""
    for motif, remplacement in _MASQUES:
        texte = motif.sub(remplacement, texte)
    return texte
