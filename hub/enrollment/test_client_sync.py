import hashlib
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
