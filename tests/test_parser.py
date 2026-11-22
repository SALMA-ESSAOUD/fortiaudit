"""Tests du parseur (semaine 4).

On lance avec : pytest
depuis la racine du projet (le dossier qui contient pyproject.toml).
Le chemin de la fixture est calculé depuis ce fichier, donc les tests
passent quel que soit le dossier d'où on lance pytest.
"""
from pathlib import Path

import pytest

from fortiaudit.parser import parse

FIXTURE = Path(__file__).parent / "fixtures" / "good.conf"


def _fixture():
    """La configuration correcte de test, déjà analysée."""
    with open(FIXTURE, encoding="utf-8") as f:
        return parse(f.read())


def test_nombre_politiques():
    cfg = _fixture()
    assert len(cfg["firewall policy"]) == 2
    assert set(cfg["firewall policy"]) == {"1", "2"}


def test_valeurs_multiples():
    cfg = _fixture()
    # Une valeur peut en avoir plusieurs : elles sont toutes dans la liste.
    assert cfg["firewall policy"]["1"]["service"] == ["HTTPS", "DNS"]
    assert cfg["system interface"]["port1"]["allowaccess"] == ["ping", "https", "ssh"]


def test_guillemets():
    cfg = _fixture()
    # Le nom entre guillemets perd ses guillemets, mais garde son contenu.
    assert "snmp_exemple" in cfg["system snmp user"]
    # Une valeur entre guillemets avec un espace reste une seule valeur.
    cfg2 = parse('config system global\n    set hostname "mon pare-feu"\nend\n')
    assert cfg2["system global"]["hostname"] == ["mon pare-feu"]


def test_unset():
    cfg = parse(
        "config system global\n"
        "    set hostname FGT-1\n"
        "    set admintimeout 5\n"
        "    unset admintimeout\n"
        "end\n"
    )
    assert cfg["system global"]["hostname"] == ["FGT-1"]
    assert "admintimeout" not in cfg["system global"]
    # Retirer une clé absente ne plante pas.
    cfg2 = parse("config system global\n    unset admintimeout\nend\n")
    assert cfg2["system global"] == {}


def test_bloc_imbrique():
    # Un bloc config à l'intérieur d'un edit (vu dans show full-configuration).
    cfg = parse(
        "config system interface\n"
        "    edit port1\n"
        "        config ipv6\n"
        "            set ip6-address 2001:db8::1/64\n"
        "        end\n"
        "    next\n"
        "end\n"
    )
    assert cfg["system interface"]["port1"]["ipv6"]["ip6-address"] == ["2001:db8::1/64"]


def test_fichier_vide():
    assert parse("") == {}
    assert parse("\n\n# juste un commentaire\n") == {}


def test_bloc_non_ferme():
    with pytest.raises(ValueError):
        parse('config system global\n    set hostname "x"\n')


def test_fermeture_en_trop():
    with pytest.raises(ValueError):
        parse("end\n")
    with pytest.raises(ValueError):
        parse("config system global\n    set hostname x\nend\nend\n")


def test_cle_plusieurs_lignes():
    # Une valeur entre guillemets coupée sur deux lignes est recollée.
    cfg = parse(
        'config system global\n'
        '    set comment "première\n'
        'deuxième ligne"\n'
        'end\n'
    )
    assert cfg["system global"]["comment"] == ["première\ndeuxième ligne"]


def test_multi_vdom():
    # config vdom puis edit root : chaque VDOM a ses propres sections,
    # la deuxième ne doit pas écraser la première.
    cfg = parse(
        "config vdom\n"
        "    edit root\n"
        "        config system interface\n"
        "            edit port1\n"
        "                set ip 192.168.122.228 255.255.255.0\n"
        "            next\n"
        "        end\n"
        "    next\n"
        "    edit client\n"
        "        config system interface\n"
        "            edit port1\n"
        "                set ip 10.0.0.1 255.255.255.0\n"
        "            next\n"
        "        end\n"
        "    next\n"
        "end\n"
    )
    assert cfg["vdom"]["root"]["system interface"]["port1"]["ip"] == [
        "192.168.122.228", "255.255.255.0"]
    assert cfg["vdom"]["client"]["system interface"]["port1"]["ip"] == [
        "10.0.0.1", "255.255.255.0"]


def test_guillemet_non_ferme():
    with pytest.raises(ValueError, match="guillemet non fermé"):
        parse('config system global\n    set hostname "abc\n')


def test_set_sans_cle():
    with pytest.raises(ValueError, match="set sans clé"):
        parse("config system global\n    set\nend\n")
    with pytest.raises(ValueError, match="unset sans clé"):
        parse("config system global\n    unset\nend\n")


def test_commande_inconnue():
    with pytest.raises(ValueError, match="commande inconnue"):
        parse("config system global\n    frobnicate x\nend\n")
