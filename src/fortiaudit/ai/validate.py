"""Validation de la réponse de l'IA (semaine 8, cahier étape 2)."""
import json

REQUIRED = {'explication', 'risque', 'correction_cli'}


def validate(answer):
    """Valide la réponse JSON de l'IA.

    La réponse doit être un objet JSON avec exactement les trois clés
    attendues, toutes des chaînes de texte. Sinon, ValueError : la
    réponse est rejetée, elle n'est jamais affichée comme une vraie
    explication (et elle compte comme fausse dans l'évaluation).
    """
    data = json.loads(answer)
    if not isinstance(data, dict):
        raise ValueError('réponse IA invalide')
    if set(data) != REQUIRED or not all(isinstance(v, str)
                                        for v in data.values()):
        raise ValueError('réponse IA invalide')
    return data
