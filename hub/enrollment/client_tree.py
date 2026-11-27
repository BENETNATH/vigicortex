"""Fonctions pures de l'arbre client : manifeste + rev (content-addressée).

Extraites d'enroll.py pour pouvoir être importées SANS EFFET DE BORD :
enroll instancie son app et ouvre sa base SQLite au niveau module
(app = create_app(...)), ce qui est interdit depuis un sandbox en
lecture seule (vigicortex-analyze : ProtectSystem=strict, CWD non
écrivable) — l'analyzeur calcule le rev de l'arbre qu'il sert pour
détecter la dérive de sync des cibles (client_sync).
"""
import hashlib
import os
from typing import Any

# Fichiers utiles uniquement à la phase de bootstrap (avant enrôlement) :
# exclus du manifeste de sync — ils n'ont aucun rôle sur une cible déjà
# enrôlée, et leur ré-génération (bootstrap) inutilement change la rev de
# l'arbre. (audit 24/11 : ils étaient poussés vers les cibles enrôlées.)
_BOOTSTRAP_ONLY_FILES = frozenset({
    "vigicortex-bootstrap.sh",
    "regen_bootstrap.py",
})


def _client_tree(client_dir: str) -> dict[str, dict[str, Any]]:
    """Manifeste de l'arbre client : chemin relatif -> {sha256, size, mode}.

    Fichiers réguliers uniquement — les SYMLINKS sont exclus (un lien qui
    sortirait de l'arbre permettrait de servir n'importe quel fichier du
    hub). Les fichiers de test (test_*) ne font pas partie du client
    déployé sur les cibles : exclus du manifeste.

    Audit (24/11) : exclus aussi
      - ``__pycache__`` / ``*.pyc`` : artefacts de build Python (si python3
        exécute regen_bootstrap.py ou gen_alloy.py dans l'arbre, les .pyc
        partaient vers les cibles — fichiers orphelins qui changent de rev
        sans aucune utilité sur la cible) ;
      - ``vigicortex-bootstrap.sh`` / ``regen_bootstrap.py`` : fichiers du
        BOOTSTRAP (phase initiale, embarqués dans le script lui-même). Ils
        n'ont aucun rôle sur une cible déjà enrôlée — et le bootstrap
        ré-généré à chaque evolution de l'arbre obligeait chaque cible à
        ré-télécharger 100 Ko inutiles.
    """
    root = os.path.realpath(client_dir)
    files: dict[str, dict[str, Any]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        # ne descend jamais dans les caches Python
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for name in sorted(filenames):
            if name.startswith("test_"):
                continue
            if name.endswith(".pyc") or name in _BOOTSTRAP_ONLY_FILES:
                continue
            full = os.path.join(dirpath, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, root)
            with open(full, "rb") as f:
                data = f.read()
            st = os.lstat(full)
            files[rel] = {
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": st.st_size,
                "mode": format(st.st_mode & 0o777, "04o"),
            }
    return files


def _client_rev(files: dict[str, dict[str, Any]]) -> str:
    """Empreinte de l'arbre (content-addressée) : stable si et seulement si
    tous les fichiers (chemin + contenu + MODE) sont identiques. Le mode fait
    partie du rev : un bit exécutable perdu côté hub doit re-déclencher la
    livraison (sinon la cible « à jour » en contenu garde un mode erroné
    pour toujours — incident du 17/11 : collect.sh livré en 0644 → 203/EXEC)."""
    h = hashlib.sha256()
    for rel in sorted(files):
        h.update(("%s:%s:%s\n" % (rel, files[rel]["mode"], files[rel]["sha256"])).encode())
    return h.hexdigest()
