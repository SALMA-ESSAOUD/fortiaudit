"""Sauvegarde d'une configuration FortiGate (semaine 3).

`fortiaudit backup <fichier.conf>` :
1. Vérifie que le fichier est masqué (ligne #password_mask=1).
2. Calcule le SHA256 du fichier (son empreinte).
3. Le copie dans le dépôt privé sous un nom daté.
4. Compare avec la sauvegarde précédente : si rien n'a changé,
   ne committe rien ; sinon, committe avec le SHA256 dans le message.

Le programme ne modifie jamais le pare-feu : il lit le fichier
exporté (à la main, depuis l'interface web) et l'archive dans Git.
"""
import hashlib
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path


def sha256_of(path):
    """L'empreinte SHA256 d'un fichier, en hexadécimal.

    Le SHA256, c'est comme une empreinte digitale : le même fichier
    donne toujours la même empreinte, et un seul caractère changé
    donne une empreinte complètement différente.
    """
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_masked(path):
    """Vrai si le fichier a été exporté avec Mask sensitive information."""
    text = Path(path).read_text(errors="ignore")
    return "#password_mask=1" in text


def run_git(repo, *args):
    """Lance une commande git dans le dépôt privé."""
    result = subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"git {' '.join(args)} a échoué :\n{result.stderr.strip()}")
        sys.exit(1)
    return result.stdout.strip()


def cmd_backup(args):
    config = Path(args.config)
    repo = Path(args.repo)
    if not config.is_file():
        print(f"Erreur : fichier introuvable : {config}")
        return 1
    if not is_masked(config):
        print("Erreur : ce fichier n'est pas masqué (pas de #password_mask=1).")
        print("Exporte-le depuis le FortiGate avec Mask sensitive information.")
        return 1
    if not (repo / ".git").is_dir():
        print(f"Erreur : dépôt Git introuvable : {repo}")
        return 1
    fingerprint = sha256_of(config)
    dest = repo / f"fgt-lab-{date.today():%Y-%m-%d}.conf"
    if dest.is_file() and sha256_of(dest) == fingerprint:
        print(f"Rien n'a changé : {dest.name} est déjà à jour ({fingerprint[:12]}...).")
        return 0
    shutil.copyfile(config, dest)
    run_git(repo, "add", dest.name)
    run_git(repo, "commit", "-m",
            f"backup: {dest.name} (sha256: {fingerprint})")
    print(f"Sauvegardé : {dest.name} (sha256: {fingerprint})")
    return 0
