"""Tests de la semaine 8 : IA (anonymisation, validation, client LLM,
commande explain).

Le client LLM est testé contre un faux serveur HTTP local qui parle
le protocole OpenAI : le vrai code urllib est exercé, sans aucun
appel vers l'extérieur.
"""
import json
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from fortiaudit.ai import llm
from fortiaudit.ai.anonymize import (anonymize, anonymize_names, restore)
from fortiaudit.ai.explain import build_constat, build_prompt, explain_finding
from fortiaudit.ai.validate import validate
from fortiaudit.audit import Result, load_rules, run
from fortiaudit.cli import cmd_explain
from fortiaudit.parser import parse

FIXTURES = Path(__file__).parent / "fixtures"
REGLES = Path(__file__).parent.parent / "rules" / "fortiaudit.yml"

BONNE_REPONSE = json.dumps({
    "explication": "La règle n'est pas respectée.",
    "risque": "Un attaquant peut en profiter.",
    "correction_cli": "config system global\nset admin-https-redirect enable\nend",
})


# ---------------------------------------------------------------- anonymize

def test_anonymize_remplace_les_ip():
    texte, mapping = anonymize("de 192.168.1.1 vers 10.0.0.5")
    assert texte == "de IP_1 vers IP_2"
    assert mapping == {"192.168.1.1": "IP_1", "10.0.0.5": "IP_2"}
    assert "192.168.1.1" not in texte and "10.0.0.5" not in texte


def test_anonymize_meme_ip_meme_jeton():
    texte, mapping = anonymize("192.168.1.1 et encore 192.168.1.1")
    assert texte == "IP_1 et encore IP_1"
    assert mapping == {"192.168.1.1": "IP_1"}


def test_anonymize_sans_ip():
    texte, mapping = anonymize("aucune adresse ici")
    assert texte == "aucune adresse ici"
    assert mapping == {}


def test_anonymize_ne_touche_pas_aux_nombres():
    texte, mapping = anonymize("le port 8080 et 14 caractères")
    assert texte == "le port 8080 et 14 caractères"
    assert mapping == {}


def test_restore_ip1_ip10():
    """Le cas indispensable du cahier : IP_1 et IP_10 ne se confondent pas."""
    ips = [f"10.0.0.{i}" for i in range(1, 11)]
    texte = " ".join(ips)
    anon, mapping = anonymize(texte)
    assert "IP_1" in anon and "IP_10" in anon
    assert restore(anon, mapping) == texte
    assert restore("IP_10", mapping) == "10.0.0.10"
    assert restore("IP_1", mapping) == "10.0.0.1"
    assert restore("IP_1 et IP_10", mapping) == "10.0.0.1 et 10.0.0.10"


def test_restore_jeton_inconnu_laisse_tel_quel():
    assert restore("voir IP_99", {"192.168.1.1": "IP_1"}) == "voir IP_99"


# ------------------------------------------------------------ anonymize_names

def test_anonymize_names_objets_remplaces():
    texte, mapping = anonymize_names(
        "objets inutilisés : OLD-Test-net, NTP-SRV",
        {"OLD-Test-net": "OBJ", "NTP-SRV": "OBJ"})
    assert texte == "objets inutilisés : OBJ_1, OBJ_2"
    assert "OLD-Test-net" not in texte and "NTP-SRV" not in texte
    assert mapping == {"OLD-Test-net": "OBJ_1", "NTP-SRV": "OBJ_2"}


def test_anonymize_names_all_none_conserves():
    texte, mapping = anonymize_names(
        "source all, destination none", {"all": "OBJ", "none": "OBJ"})
    assert texte == "source all, destination none"
    assert mapping == {}


def test_anonymize_names_restore():
    texte, mapping = anonymize_names(
        "admin, LAN-net", {"admin": "ADMIN", "LAN-net": "OBJ"})
    assert restore(texte, mapping) == "admin, LAN-net"


def test_anonymize_names_nom_long_avant_nom_court():
    texte, mapping = anonymize_names(
        "Serveurs-DMZ et Serveurs",
        {"Serveurs": "OBJ", "Serveurs-DMZ": "OBJ"})
    assert texte == "OBJ_1 et OBJ_2"
    assert mapping == {"Serveurs-DMZ": "OBJ_1", "Serveurs": "OBJ_2"}


# ------------------------------------------------------------------ validate

def test_validate_ok():
    assert validate(BONNE_REPONSE)["explication"] == "La règle n'est pas respectée."


def test_validate_json_invalide():
    with pytest.raises(ValueError):
        validate("ceci n'est pas du JSON")


def test_validate_cle_manquante():
    with pytest.raises(ValueError):
        validate(json.dumps({"explication": "x", "risque": "y"}))


def test_validate_cle_en_trop():
    with pytest.raises(ValueError):
        validate(json.dumps({"explication": "x", "risque": "y",
                             "correction_cli": "z", "score": "10"}))


def test_validate_valeur_non_chaine():
    with pytest.raises(ValueError):
        validate(json.dumps({"explication": "x", "risque": "y",
                             "correction_cli": 42}))


def test_validate_pas_un_objet():
    with pytest.raises(ValueError):
        validate("[1, 2, 3]")
    with pytest.raises(ValueError):
        validate("42")


# ----------------------------------------------------------------------- llm

def _corps_openai(contenu):
    return json.dumps(
        {"choices": [{"message": {"role": "assistant",
                                  "content": contenu}}]}).encode("utf-8")


class _FauxLLM(BaseHTTPRequestHandler):
    """Faux serveur OpenAI : renvoie la réponse fixée sur le serveur."""

    def do_POST(self):
        longueur = int(self.headers.get("Content-Length", 0))
        self.rfile.read(longueur)
        self.send_response(self.server.code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(self.server.reponse)

    def log_message(self, *args):
        pass


@pytest.fixture
def serveur_llm():
    """Lance le faux serveur sur un port libre, le coupe à la fin."""
    serveur = ThreadingHTTPServer(("127.0.0.1", 0), _FauxLLM)
    serveur.code = 200
    serveur.reponse = _corps_openai("bonjour")
    fil = threading.Thread(target=serveur.serve_forever, daemon=True)
    fil.start()
    yield serveur
    serveur.shutdown()
    serveur.server_close()


def _url(serveur):
    return f"http://127.0.0.1:{serveur.server_port}/v1"


def test_chat_ok(serveur_llm):
    assert llm.chat("bonjour", base_url=_url(serveur_llm)) == "bonjour"


def test_chat_erreur_http(serveur_llm):
    serveur_llm.code = 500
    serveur_llm.reponse = b'{"error": "boom"}'
    with pytest.raises(llm.LLMError, match="HTTP 500"):
        llm.chat("bonjour", base_url=_url(serveur_llm))


def test_chat_injoignable():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port_ferme = s.getsockname()[1]
    s.close()
    with pytest.raises(llm.LLMError, match="injoignable"):
        llm.chat("bonjour", base_url=f"http://127.0.0.1:{port_ferme}/v1",
                 timeout=5)


def test_chat_delai_depasse(monkeypatch):
    """Un modèle qui ne répond pas dans le délai lève LLMError."""
    def _lent(*args, **kwargs):
        raise TimeoutError("timed out")
    monkeypatch.setattr("urllib.request.urlopen", _lent)
    with pytest.raises(llm.LLMError, match="délai"):
        llm.chat("bonjour", base_url="http://127.0.0.1:9/v1", timeout=5)


def test_chat_reponse_sans_contenu(serveur_llm):
    serveur_llm.reponse = b'{"choices": []}'
    with pytest.raises(llm.LLMError, match="sans contenu"):
        llm.chat("bonjour", base_url=_url(serveur_llm))


def test_configuration_defaut(monkeypatch):
    for var in ("FORTIAUDIT_LLM_BASE_URL", "FORTIAUDIT_LLM_MODEL",
                "FORTIAUDIT_LLM_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    cfg = llm.configuration()
    assert cfg["base_url"] == "http://localhost:11434/v1"
    assert cfg["model"] == "qwen2.5:3b"
    assert cfg["api_key"] == ""


def test_configuration_env(monkeypatch):
    monkeypatch.setenv("FORTIAUDIT_LLM_BASE_URL", "http://exemple:8080/v1/")
    monkeypatch.setenv("FORTIAUDIT_LLM_MODEL", "llama3.2:3b")
    monkeypatch.setenv("FORTIAUDIT_LLM_API_KEY", "cle-test")
    cfg = llm.configuration()
    assert cfg["base_url"] == "http://exemple:8080/v1"
    assert cfg["model"] == "llama3.2:3b"
    assert cfg["api_key"] == "cle-test"


# ------------------------------------------------------------------- explain

def _resultat_fa019_demo():
    cfg = parse((FIXTURES / "demo.conf").read_text(encoding="utf-8"))
    regles = load_rules(str(REGLES))
    for r in run(cfg, regles):
        if r.rule_id == "FA-019":
            return r, cfg
    raise AssertionError("FA-019 introuvable dans demo.conf")


def test_build_constat_fa019_sans_noms():
    """Le cas du cahier : FA-019 liste des noms d'objets, aucun ne part."""
    result, cfg = _resultat_fa019_demo()
    assert result.status == "FAIL"
    assert result.items == ["NTP-SRV", "OLD-Test-net"]
    constat, mapping = build_constat(result, cfg)
    assert "NTP-SRV" not in constat and "OLD-Test-net" not in constat
    assert "OBJ_1" in constat and "OBJ_2" in constat
    assert "192.168" not in constat
    assert constat.startswith("règle FA-019")


def test_build_constat_ip_anonymisee():
    cfg = parse((FIXTURES / "demo.conf").read_text(encoding="utf-8"))
    result = Result(rule_id="FA-001", title="Test", severity="critical",
                    status="FAIL", items=["192.168.10.5", "10.0.0.1"])
    constat, mapping = build_constat(result, cfg)
    assert "192.168.10.5" not in constat and "10.0.0.1" not in constat
    assert "IP_1" in constat and "IP_2" in constat


def test_build_prompt_ne_contient_que_la_regle():
    prompt = build_prompt("règle FA-007 (Journaux), valeur trouvée : aucun détail")
    assert "FA-007" in prompt
    assert "Tu ne notes pas" in prompt
    assert "uniquement en JSON" in prompt


def _fausse_ia(reponse):
    def appel(prompt):
        return reponse
    return appel


def test_explain_finding_ok_et_restauration():
    cfg = parse("""
config firewall address
    edit "Mon-Objet"
        set subnet 192.168.1.0 255.255.255.0
    next
end
""")
    result = Result(rule_id="FA-019", title="Objets inutilisés",
                    severity="low", status="FAIL",
                    items=["Mon-Objet", "192.168.1.1"])
    reponse = json.dumps({
        "explication": "L'objet OBJ_1 à IP_1 est inutilisé.",
        "risque": "Il encombre la configuration.",
        "correction_cli": "config firewall address\ndelete OBJ_1\nend",
    })
    donnees = explain_finding(result, cfg, llm_call=_fausse_ia(reponse))
    assert donnees["explication"] == "L'objet Mon-Objet à 192.168.1.1 est inutilisé."
    assert donnees["correction_cli"] == ("config firewall address\n"
                                         "delete Mon-Objet\nend")


def test_explain_finding_json_invalide():
    result = Result(rule_id="FA-007", title="Journaux", severity="medium",
                    status="FAIL", items=[])
    with pytest.raises(ValueError):
        explain_finding(result, {}, llm_call=_fausse_ia("pas du JSON"))


# ----------------------------------------------------------------------- cli

def _args(config, rule=None):
    return types.SimpleNamespace(config=str(config), rule=rule,
                                 profile=None, rules=str(REGLES))


def _ia_injoignable(prompt):
    raise llm.LLMError("modèle injoignable")


def test_cli_explain_sans_modele(monkeypatch, capsys):
    monkeypatch.setattr(llm, "chat", _ia_injoignable)
    code = cmd_explain(_args(FIXTURES / "bad.conf", rule="FA-007"))
    assert code == 1
    sortie = capsys.readouterr().out
    assert "Ollama" in sortie and "ollama pull" in sortie


def test_cli_explain_regle_pass(capsys):
    code = cmd_explain(_args(FIXTURES / "good.conf", rule="FA-001"))
    assert code == 0
    assert "rien à expliquer" in capsys.readouterr().out


def test_cli_explain_regle_inconnue(capsys):
    code = cmd_explain(_args(FIXTURES / "bad.conf", rule="FA-999"))
    assert code == 1
    assert "règle inconnue" in capsys.readouterr().out


def test_cli_explain_sans_echec(capsys):
    code = cmd_explain(_args(FIXTURES / "good.conf"))
    assert code == 0
    assert "Aucun constat en échec" in capsys.readouterr().out


def test_cli_explain_ok(monkeypatch, capsys):
    monkeypatch.setattr(llm, "chat", _fausse_ia(BONNE_REPONSE))
    code = cmd_explain(_args(FIXTURES / "bad.conf", rule="FA-007"))
    assert code == 0
    sortie = capsys.readouterr().out
    assert "FA-007" in sortie
    assert "Explication" in sortie and "Risque" in sortie
    assert "À vérifier dans la documentation" in sortie


def test_cli_explain_reponse_invalide(monkeypatch, capsys):
    monkeypatch.setattr(llm, "chat", _fausse_ia("pas du JSON"))
    code = cmd_explain(_args(FIXTURES / "bad.conf", rule="FA-007"))
    assert code == 1
    assert "rejetée" in capsys.readouterr().out
