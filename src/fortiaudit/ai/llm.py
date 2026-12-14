"""Client minimal pour un modèle de langage (semaine 8).

Le client parle le protocole OpenAI (/v1/chat/completions) avec la
bibliothèque standard uniquement (urllib) : aucune nouvelle
dépendance. Par défaut, il s'adresse à Ollama, qui tourne sur la
machine (http://localhost:11434/v1) : rien ne sort de chez soi.
Trois variables d'environnement permettent de le configurer :
FORTIAUDIT_LLM_BASE_URL, FORTIAUDIT_LLM_MODEL, FORTIAUDIT_LLM_API_KEY
(cette dernière est vide par défaut : Ollama n'en demande pas).
"""
import json
import os
import urllib.error
import urllib.request

BASE_URL_DEFAUT = 'http://localhost:11434/v1'
MODELE_DEFAUT = 'qwen2.5:3b'


class LLMError(Exception):
    """Le modèle est injoignable ou sa réponse est inutilisable."""


def configuration():
    """Lit la configuration du modèle (variables d'environnement)."""
    return {
        'base_url': os.environ.get('FORTIAUDIT_LLM_BASE_URL',
                                   BASE_URL_DEFAUT).rstrip('/'),
        'model': os.environ.get('FORTIAUDIT_LLM_MODEL', MODELE_DEFAUT),
        'api_key': os.environ.get('FORTIAUDIT_LLM_API_KEY', ''),
    }


def chat(prompt, base_url=None, model=None, api_key=None, timeout=120):
    """Envoie un prompt au modèle et renvoie sa réponse (texte).

    Lève LLMError si le modèle est injoignable, s'il répond une
    erreur HTTP, s'il ne répond pas dans le délai imparti, ou si sa
    réponse n'a pas la forme attendue. La température est à 0 : le
    modèle donne la réponse la plus probable, pas une réponse tirée
    au hasard.
    """
    cfg = configuration()
    base_url = (base_url or cfg['base_url']).rstrip('/')
    model = model or cfg['model']
    api_key = api_key if api_key is not None else cfg['api_key']
    corps = json.dumps({
        'model': model,
        'messages': [{'role': 'user', 'content': prompt}],
        'temperature': 0,
    }).encode('utf-8')
    requete = urllib.request.Request(
        f'{base_url}/chat/completions', data=corps, method='POST',
        headers={'Content-Type': 'application/json'})
    if api_key:
        requete.add_header('Authorization', f'Bearer {api_key}')
    try:
        with urllib.request.urlopen(requete, timeout=timeout) as reponse:
            donnees = json.loads(reponse.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        raise LLMError(f'le modèle a répondu une erreur HTTP {e.code}') from e
    except urllib.error.URLError as e:
        raise LLMError(f'modèle injoignable à {base_url} ({e.reason})') from e
    except TimeoutError as e:
        raise LLMError("le modèle n'a pas répondu dans le délai imparti") from e
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise LLMError('réponse du modèle illisible (pas du JSON)') from e
    try:
        return donnees['choices'][0]['message']['content']
    except (KeyError, IndexError, TypeError) as e:
        raise LLMError('réponse du modèle sans contenu utilisable') from e
