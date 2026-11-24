import base64
import hashlib
import json
import os
import tempfile

import os

from fastapi.testclient import TestClient

from enroll import create_app

# Audit CRITIQUE-1 : approve/revoke sont des routes admin (secret header) ;
# le secret de test est défini par conftest.py.
ADMIN = {"X-VigiCortex-Admin": os.environ.get("VIGICORTEX_ADMIN_SECRET", "test-admin-secret")}


def _make_tree(root: str, files: dict[str, str]) -> None:
    for rel, content in files.items():
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(full, 0o755 if rel.endswith(".sh") else 0o644)


def make_client_sync(files: dict[str, str] | None = None, revoke: bool = False):
    """App avec un arbre client testé + une cible approuvée (token).

    files=None -> client_dir non configuré (le hub doit répondre 503).
    """
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    data_dir = tempfile.mkdtemp()
    client_dir = None
    if files is not None:
        client_dir = tempfile.mkdtemp()
        _make_tree(client_dir, files)
    app = create_app(db, data_dir, client_dir)
    client = TestClient(app)
    eid = client.post("/enroll", json={"hostname": "sync-vm-01"}).json()["id"]
    token = client.post(f"/enroll/{eid}/approve", headers=ADMIN).json()["token"]
    if revoke:
        client.post(f"/enroll/{eid}/revoke", headers=ADMIN)
    return client, token, db, data_dir, client_dir


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_manifest_503_when_not_configured():
    client, token, _, _, _ = make_client_sync(None)
    r = client.get("/client/manifest", headers=_auth(token))
    assert r.status_code == 503


def test_manifest_contents_and_modes():
    client, token, _, _, _ = make_client_sync({"a.sh": "echo 1\n", "lib/b.txt": "x" * 100})
    r = client.get("/client/manifest", headers=_auth(token))
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"rev", "files"}
    assert len(body["files"]) == 2
    f = body["files"]["a.sh"]
    assert f["sha256"] == hashlib.sha256(b"echo 1\n").hexdigest()
    assert f["size"] == 7
    assert f["mode"] == "0755"
    assert body["files"]["lib/b.txt"]["mode"] == "0644"


def test_rev_stable_across_calls_and_mtimes():
    client, token, _, _, _ = make_client_sync({"a.sh": "echo 1\n"})
    r1 = client.get("/client/manifest", headers=_auth(token)).json()
    r2 = client.get("/client/manifest", headers=_auth(token)).json()
    assert r1["rev"] == r2["rev"]


def test_rev_changes_with_content():
    client, token, _, _, client_dir = make_client_sync({"a.sh": "echo 1\n"})
    assert client_dir is not None
    rev1 = client.get("/client/manifest", headers=_auth(token)).json()["rev"]
    with open(os.path.join(client_dir, "a.sh"), "w") as f:
        f.write("echo 2\n")
    rev2 = client.get("/client/manifest", headers=_auth(token)).json()["rev"]
    assert rev1 != rev2


def test_test_files_excluded_from_manifest():
    client, token, _, _, _ = make_client_sync({"a.sh": "echo 1\n", "test_flow.sh": "nope"})
    body = client.get("/client/manifest", headers=_auth(token)).json()
    assert "a.sh" in body["files"]
    assert "test_flow.sh" not in body["files"]


def test_bootstrap_and_pycache_excluded_from_manifest():
    """Audit (24/11) : les artefacts Python (__pycache__/​*.pyc) et les fichiers
    du bootstrap (uniquement utiles à la phase initiale, autoportante) ne
    doivent PAS être poussés vers les cibles déjà enrôlées — ils changeaient
    la rev de l'arbre sans utilité et gonflaient chaque sync."""
    client, token, _, _, _ = make_client_sync({
        "a.sh": "echo 1\n",
        "__pycache__/x.cpython-313.pyc": "PYC",
        "alloy/__pycache__/gen_alloy.cpython-313.pyc": "PYC",
        "stray.pyc": "PYC",
        "regen_bootstrap.py": "# regen",
        "vigicortex-bootstrap.sh": "# bootstrap",
    })
    body = client.get("/client/manifest", headers=_auth(token)).json()
    assert "a.sh" in body["files"]
    for rel in ("__pycache__/x.cpython-313.pyc",
                "alloy/__pycache__/gen_alloy.cpython-313.pyc",
                "stray.pyc", "regen_bootstrap.py", "vigicortex-bootstrap.sh"):
        assert rel not in body["files"], f"{rel} doit être exclu du manifeste"


def test_file_returns_exact_bytes():
    content = "echo 1\n" * 50
    client, token, _, _, _ = make_client_sync({"a.sh": content})
    r = client.get("/client/file", params={"path": "a.sh"}, headers=_auth(token))
    assert r.status_code == 200
    assert r.text == content
    assert r.headers["content-type"].startswith("text/plain")


def test_file_401_without_token_and_with_bad_token():
    client, token, _, _, _ = make_client_sync({"a.sh": "echo 1\n"})
    assert client.get("/client/manifest").status_code == 401
    assert client.get("/client/file", params={"path": "a.sh"}).status_code == 401
    assert client.get("/client/file", params={"path": "a.sh"},
                     headers=_auth("wrong-token")).status_code == 401


def test_file_401_with_revoked_token():
    client, token, _, _, _ = make_client_sync({"a.sh": "echo 1\n"}, revoke=True)
    assert client.get("/client/file", params={"path": "a.sh"},
                      headers=_auth(token)).status_code == 401


def test_file_path_traversal_rejected():
    client, token, _, _, _ = make_client_sync({"a.sh": "echo 1\n"})
    for bad in ("../etc/passwd", "/etc/passwd", "a/../../etc/hostname", "foo bar.sh"):
        r = client.get("/client/file", params={"path": bad}, headers=_auth(token))
        assert r.status_code == 400, f"doit refuser {bad!r} (got {r.status_code})"


def test_file_404_when_missing():
    client, token, _, _, _ = make_client_sync({"a.sh": "echo 1\n"})
    r = client.get("/client/file", params={"path": "nope.sh"}, headers=_auth(token))
    assert r.status_code == 404


def test_symlink_escaping_tree_is_served_nowhere():
    client, token, _, _, client_dir = make_client_sync({"a.sh": "echo 1\n"})
    assert client_dir is not None
    os.symlink("/etc/hostname", os.path.join(client_dir, "evil.sh"))
    body = client.get("/client/manifest", headers=_auth(token)).json()
    assert "evil.sh" not in body["files"]  # exclu du manifeste
    r = client.get("/client/file", params={"path": "evil.sh"}, headers=_auth(token))
    assert r.status_code in (400, 404)  # et impossible à servir
    assert "hostname" not in r.text


def test_symlink_inside_tree_not_served():
    client, token, _, _, client_dir = make_client_sync({"a.sh": "echo 1\n"})
    assert client_dir is not None
    os.symlink(os.path.join(client_dir, "a.sh"), os.path.join(client_dir, "link.sh"))
    body = client.get("/client/manifest", headers=_auth(token)).json()
    assert "link.sh" not in body["files"]
    assert client.get("/client/file", params={"path": "link.sh"},
                      headers=_auth(token)).status_code == 404


def test_file_too_large_413():
    big = "x" * (2 * 1024 * 1024 + 1)
    client, token, _, _, _ = make_client_sync({"big.bin": big})
    r = client.get("/client/file", params={"path": "big.bin"}, headers=_auth(token))
    assert r.status_code == 413


# --- incident 17/11 : le mode fait partie du rev (livraison d'un 0644) ------

def test_client_rev_changes_on_mode_only(tmp_path):
    """Un changement de MODE seul (contenu identique) doit changer le rev :
    sinon une cible « à jour » en contenu ne reçoit jamais le mode corrigé
    (incident : collect.sh livré en 0644 → systemd 203/EXEC)."""
    import enroll
    d = tmp_path / "client"
    d.mkdir()
    f = d / "collect.sh"
    f.write_text("#!/bin/sh\n")
    f.chmod(0o755)
    files1 = enroll._client_tree(str(d))
    rev1 = enroll._client_rev(files1)
    f.chmod(0o644)                      # contenu identique, mode cassé
    files2 = enroll._client_tree(str(d))
    rev2 = enroll._client_rev(files2)
    assert rev1 != rev2, "un changement de mode seul doit changer le rev"
    assert files1["collect.sh"]["sha256"] == files2["collect.sh"]["sha256"]


# --- S1 : signature du manifeste (spec 2026-11-23 client-manifest-signing) ----
# La clé est injectée par env VIGICORTEX_CLIENT_MANIFEST_KEY (chemin d'une clé
# privée Ed25519 PEM), lue à chaque requête : les tests font
# monkeypatch.setenv avec une paire ÉPHÉMÈRE du tmp du test (jamais de secret
# réel). Vérification INDÉPENDANTE : la signature est vérifiée directement via
# la clé publique en mémoire (cryptography) sur le body ré-déduit du corps
# servi — jamais via les fonctions d'encapsulation du signataire.

def _ed25519(tmp_path):
    """Paire Ed25519 ÉPHÉMÈRE du tmp du test (jamais de secret réel), via
    openssl : retourne (chemin de la privée PEM, chemin de la publique PEM)."""
    import subprocess
    priv = tmp_path / "manifest.key"
    pub = tmp_path / "manifest.pub"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(priv)],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
                   check=True, capture_output=True)
    return str(priv), str(pub)


def _canonical(d: dict) -> bytes:
    """Sérialisation déterministe du body signé (rev + files) — le corps
    EXACT que le hub doit signer et que la cible ré-duit de la réponse."""
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _verify_openssl(pub: str, body: bytes, sig_b64: str) -> bool:
    """Vérification INDÉPENDANTE d'une signature : openssl pkeyutl -verify
    -rawin sur le body ré-déduit — un chemin de vérification DIFFÉRENT de
    l'encapsulation du signataire (jamais de réutilisation de la fonction de
    signature d'enroll)."""
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        body_p = os.path.join(td, "body")
        sig_p = os.path.join(td, "sig")
        with open(body_p, "wb") as f:
            f.write(body)
        with open(sig_p, "wb") as f:
            f.write(base64.b64decode(sig_b64))
        r = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub,
             "-rawin", "-in", body_p, "-sigfile", sig_p],
            capture_output=True,
        )
        return r.returncode == 0


def test_manifest_signature_present_and_valid(tmp_path, monkeypatch):
    """S1 : le manifeste embarque « signature » (Ed25519 sur le body exact,
    base64), valide CONTRE LA CLÉ PUBLIQUE — vérification indépendante."""
    key, pub = _ed25519(tmp_path)
    monkeypatch.setenv("VIGICORTEX_CLIENT_MANIFEST_KEY", key)
    client, token, _, _, _ = make_client_sync({"a.sh": "echo 1\n", "lib/b.txt": "x" * 100})
    r = client.get("/client/manifest", headers=_auth(token))
    assert r.status_code == 200
    body = r.json()
    assert "signature" in body
    assert set(body) == {"rev", "files", "signature"}
    # Vérification indépendante : body ré-déduit du corps servi (sans le champ
    # « signature » — lui-même non couvert) + clé publique du test.
    signed = {k: body[k] for k in body if k != "signature"}
    assert _verify_openssl(pub, _canonical(signed), body["signature"])
    # Contrôle négatif : un body altéré d'UN octet ne doit PAS vérifier
    # (la signature couvre bien le body exact, pas « n'importe quoi »).
    bad_body = bytearray(_canonical(signed))
    bad_body[10] ^= 0x01
    assert not _verify_openssl(pub, bytes(bad_body), body["signature"])


def test_manifest_signature_deterministic(tmp_path, monkeypatch):
    """S1 : même contenu -> même signature (deux appels, et deux apps aux
    arbres identiques) ; manifeste changé -> signature différente."""
    key, _ = _ed25519(tmp_path)
    monkeypatch.setenv("VIGICORTEX_CLIENT_MANIFEST_KEY", key)
    c1, t1, *_ = make_client_sync({"a.sh": "echo 1\n"})
    c2, t2, *_ = make_client_sync({"a.sh": "echo 1\n"})
    s1 = c1.get("/client/manifest", headers=_auth(t1)).json()["signature"]
    s1b = c1.get("/client/manifest", headers=_auth(t1)).json()["signature"]
    s2 = c2.get("/client/manifest", headers=_auth(t2)).json()["signature"]
    assert s1 == s1b == s2, "même contenu -> signature stable (déterminisme Ed25519)"
    c3, t3, _, _, cdir3 = make_client_sync({"a.sh": "echo 1\n"})
    with open(os.path.join(cdir3, "a.sh"), "w") as f:
        f.write("echo 2\n")
    s3 = c3.get("/client/manifest", headers=_auth(t3)).json()["signature"]
    assert s3 != s1, "manifeste changé -> signature différente"


def test_manifest_unsigned_without_key(tmp_path, monkeypatch):
    """S1 : sans clé générée côté hub, le manifeste est servi SANS signature
    (champ absent, pas de crash)."""
    monkeypatch.delenv("VIGICORTEX_CLIENT_MANIFEST_KEY", raising=False)
    client, token, _, _, _ = make_client_sync({"a.sh": "echo 1\n"})
    r = client.get("/client/manifest", headers=_auth(token))
    assert r.status_code == 200
    assert "signature" not in r.json()
    assert set(r.json()) == {"rev", "files"}


def test_manifest_unsigned_when_key_invalid(tmp_path, monkeypatch):
    """S1 : chemin de clé invalide (pas un Ed25519) -> manifeste servi SANS
    signature, pas de crash (et jamais un corps signé par une autre famille)."""
    bad = tmp_path / "manifest.key"
    bad.write_text("not a key\n", encoding="utf-8")
    monkeypatch.setenv("VIGICORTEX_CLIENT_MANIFEST_KEY", str(bad))
    client, token, _, _, _ = make_client_sync({"a.sh": "echo 1\n"})
    r = client.get("/client/manifest", headers=_auth(token))
    assert r.status_code == 200
    assert "signature" not in r.json()
