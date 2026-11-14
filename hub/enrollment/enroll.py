"""Hub enrollment service.

A target VM enrolls itself by POSTing its identity + inventory to /enroll.
It stays 'pending' until an operator (via Hermes/bot) approves it, which
issues a bearer token. Only approved VMs (valid token) may push data to
/report. The hub holds no credentials toward the targets (push model).

Client self-update (read-only, still outbound-from-target):
  GET /client/manifest  -> {rev, files: {rel: {sha256, size, mode}}}
  GET /client/file?path -> raw file bytes
Both require a valid approved-target bearer token. The target PULLS the
client tree from the hub (no inbound connection to targets, push model
intact); change-only via the rev, per-file sha256 verified on the target.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

from vuls_normalize import is_raw_vuls_scan, normalize_vuls_scan
from retention import prune_host_history

# Client sync — bornes de service du /client/file
CLIENT_PATH_RE = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")
CLIENT_FILE_MAX_BYTES = 2 * 1024 * 1024  # 2 Mo par fichier
_TEXT_SUFFIXES = (".sh", ".py", ".service", ".timer", ".conf", ".hcl", ".md", ".txt", ".json")


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def retention_days() -> float:
    """Fenêtre de rétention de l'historique horodaté (défaut 7 j, alignée
    sur la rétention Loki). Configurables via WATCHTOWER_RETENTION_DAYS."""
    try:
        return float(os.environ.get("WATCHTOWER_RETENTION_DAYS", "7"))
    except ValueError:
        return 7.0


def _client_tree(client_dir: str) -> dict[str, dict[str, Any]]:
    """Manifeste de l'arbre client : chemin relatif -> {sha256, size, mode}.

    Fichiers réguliers uniquement — les SYMLINKS sont exclus (un lien qui
    sortirait de l'arbre permettrait de servir n'importe quel fichier du
    hub). Les fichiers de test (test_*) ne font pas partie du client
    déployé sur les cibles : exclus du manifeste.
    """
    root = os.path.realpath(client_dir)
    files: dict[str, dict[str, Any]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in sorted(filenames):
            if name.startswith("test_"):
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
    tous les fichiers (chemin + contenu) sont identiques."""
    h = hashlib.sha256()
    for rel in sorted(files):
        h.update(("%s:%s\n" % (rel, files[rel]["sha256"])).encode())
    return h.hexdigest()


class EnrollRequest(BaseModel):
    hostname: str
    ip: str | None = None
    os_info: dict[str, Any] = {}
    services: list[str] = []
    containers: list[str] = []
    logs: list[str] = []
    propose: dict[str, Any] = {}


class ReportRequest(BaseModel):
    type: str
    data: Any


def _row(d: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": d["id"],
        "hostname": d["hostname"],
        "ip": d["ip"],
        "os_info": json.loads(d["os_info"] or "{}"),
        "services": json.loads(d["services"] or "[]"),
        "containers": json.loads(d["containers"] or "[]"),
        "logs": json.loads(d["logs"] or "[]"),
        "propose": json.loads(d["propose"] or "{}"),
        "status": d["status"],
        "token": d["token"],
        "created_at": d["created_at"],
        "decided_at": d["decided_at"],
    }


def create_app(db_path: str, data_dir: str = "./data", client_dir: str | None = None) -> FastAPI:
    app = FastAPI()

    def get_db() -> sqlite3.Connection:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _get_pending_row(conn: sqlite3.Connection, enroll_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM enrollments WHERE id=?", (enroll_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="enrollment not found")
        if row["status"] != "pending":
            raise HTTPException(status_code=409, detail=f"enrollment is {row['status']}, not pending")
        return row

    # init schema eagerly (testable without startup events)
    conn = get_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS enrollments (
            id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            ip TEXT,
            os_info TEXT,
            services TEXT,
            containers TEXT,
            logs TEXT,
            propose TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            token TEXT UNIQUE,
            created_at TEXT NOT NULL,
            decided_at TEXT
        );
        """
    )
    conn.commit()
    conn.close()

    @app.post("/enroll", status_code=202)
    def enroll(req: EnrollRequest):
        enroll_id = secrets.token_hex(16)
        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO enrollments
                    (id, hostname, ip, os_info, services, containers, logs, propose, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    enroll_id,
                    req.hostname,
                    req.ip,
                    json.dumps(req.os_info),
                    json.dumps(req.services),
                    json.dumps(req.containers),
                    json.dumps(req.logs),
                    json.dumps(req.propose),
                    _utcnow(),
                ),
            )
        return {"id": enroll_id, "status": "pending"}

    @app.get("/pending")
    def pending():
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM enrollments WHERE status='pending' ORDER BY created_at"
            ).fetchall()
        return {"pending": [_row(r) for r in rows]}

    @app.post("/enroll/{enroll_id}/approve")
    def approve(enroll_id: str):
        with get_db() as conn:
            row = _get_pending_row(conn, enroll_id)
            token = secrets.token_urlsafe(32)
            conn.execute(
                "UPDATE enrollments SET status='approved', token=?, decided_at=? WHERE id=?",
                (token, _utcnow(), row["id"]),
            )
        return {"id": enroll_id, "status": "approved", "token": token}

    @app.post("/enroll/{enroll_id}/reject")
    def reject(enroll_id: str):
        with get_db() as conn:
            row = _get_pending_row(conn, enroll_id)
            conn.execute(
                "UPDATE enrollments SET status='rejected', decided_at=? WHERE id=?",
                (_utcnow(), row["id"]),
            )
        return {"id": enroll_id, "status": "rejected"}

    @app.post("/enroll/{enroll_id}/revoke")
    def revoke(enroll_id: str):
        # Révocation d'une cible approuvée (compromis, décommission) :
        # le token est détruit → /report renvoie 401, l'hôte sort de
        # l'inventaire. Un host révoqué doit se ré-enregistrer pour revenir.
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM enrollments WHERE id=?", (enroll_id,)
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="enrollment not found")
            if row["status"] != "approved":
                raise HTTPException(
                    status_code=409, detail=f"enrollment is {row['status']}, not approved"
                )
            conn.execute(
                "UPDATE enrollments SET status='revoked', token=NULL, decided_at=? WHERE id=?",
                (_utcnow(), row["id"]),
            )
        return {"id": enroll_id, "status": "revoked"}

    @app.get("/enroll/{enroll_id}/status")
    def status(enroll_id: str):
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM enrollments WHERE id=?", (enroll_id,)
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="enrollment not found")
        out = {"id": enroll_id, "status": row["status"]}
        if row["status"] == "approved" and row["token"]:
            out["token"] = row["token"]
        return out

    @app.get("/inventory")
    def inventory():
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM enrollments WHERE status='approved' ORDER BY hostname"
            ).fetchall()
        out = [_row(r) for r in rows]
        for d in out:
            d.pop("token", None)  # never leak tokens in the inventory
        return {"inventory": out}

    @app.post("/report")
    def report(req: ReportRequest | None = None, authorization: str = Header(default="")):
        if not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        token = authorization[len("Bearer "):]
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM enrollments WHERE token=? AND status='approved'", (token,)
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="unknown or unapproved token")
        hostname = row["hostname"]
        if req is None or not req.type:
            return {"ok": True, "hostname": hostname, "path": None}
        host_dir = os.path.join(data_dir, hostname)
        os.makedirs(host_dir, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_type = re.sub(r"[^A-Za-z0-9._-]", "_", req.type)
        # Un ScanResult Vuls brut (ou enrichi par le serveur Vuls) est
        # normalisé en schéma digest avant stockage ; les autres types
        # (os, state) sont stockés tels quels.
        payload = req.data
        if safe_type == "vuls" and is_raw_vuls_scan(payload):
            payload = normalize_vuls_scan(payload)
        path = os.path.join(host_dir, f"{safe_type}-{ts}.json")
        with open(path, "w") as f:
            json.dump(payload, f)
        with open(os.path.join(host_dir, f"{safe_type}.latest.json"), "w") as f:
            json.dump(payload, f)
        # Retention (best effort) : borne la fenêtre d'historique
        # <type>-<ts>.json de cette cible à CHAQUE push (garantie always-on ;
        # le timer watchtower-retention est le filet de sécurité).
        # Une erreur de rétention ne doit JAMAIS bloquer un push.
        try:
            prune_host_history(host_dir, retention_days())
        except Exception:
            pass
        return {"ok": True, "hostname": hostname, "path": path}

    # -------------------------------------------------- client self-update ---
    # La cible TIRE (pull) son client depuis le hub : aucun accès entrant sur
    # la cible, le modèle push (anti-propagation) reste intact. Toute cible
    # approuvée peut lire l'arbre client (identique pour toutes — aucun secret
    # dedans : les credentials vivent dans agent.conf, par cible, côté cible).
    def _client_authorized(authorization: str) -> bool:
        if not authorization.startswith("Bearer "):
            return False
        token = authorization[len("Bearer "):]
        with get_db() as conn:
            row = conn.execute(
                "SELECT 1 FROM enrollments WHERE token=? AND status='approved'", (token,)
            ).fetchone()
        return row is not None

    def _client_dir_ready() -> str | None:
        if not client_dir or not os.path.isdir(client_dir):
            raise HTTPException(status_code=503, detail="client sync non configuré sur ce hub")
        return client_dir

    @app.get("/client/manifest")
    def client_manifest(authorization: str = Header(default="")):
        if not _client_authorized(authorization):
            raise HTTPException(status_code=401, detail="missing or invalid bearer token")
        cdir = _client_dir_ready()
        files = _client_tree(cdir)
        return {"rev": _client_rev(files), "files": files}

    @app.get("/client/file")
    def client_file(path: str, authorization: str = Header(default="")):
        if not _client_authorized(authorization):
            raise HTTPException(status_code=401, detail="missing or invalid bearer token")
        cdir = _client_dir_ready()
        if not CLIENT_PATH_RE.match(path) or ".." in path.split("/"):
            raise HTTPException(status_code=400, detail="invalid path")
        raw = os.path.join(cdir, path)
        # Les symlinks sont refusés TELS QUEMÉME (avant résolution) : un lien
        # résolu pointerait dans l'arbre ou dehors, et les deux cas doivent
        # rester impossibles à servir via ce chemin.
        if os.path.islink(raw):
            raise HTTPException(status_code=404, detail="file not found")
        full = os.path.realpath(raw)
        root = os.path.realpath(cdir)
        # Containment : le chemin résolu doit rester DANS l'arbre (filet
        # anti-escapes, en plus de la regex).
        if full != root and not full.startswith(root + os.sep):
            raise HTTPException(status_code=400, detail="path escapes the client tree")
        if not os.path.isfile(full):
            raise HTTPException(status_code=404, detail="file not found")
        size = os.path.getsize(full)
        if size > CLIENT_FILE_MAX_BYTES:
            raise HTTPException(status_code=413, detail="file too large for client sync")
        with open(full, "rb") as f:
            data = f.read()
        media = "text/plain; charset=utf-8" if path.endswith(_TEXT_SUFFIXES) else "application/octet-stream"
        return Response(content=data, media_type=media)

    return app


# Module-level app for `uvicorn enroll:app` (paths from env, overridable).
app = create_app(
    os.environ.get("WATCHTOWER_DB", "./watchtower.db"),
    os.environ.get("WATCHTOWER_DATA_DIR", "./data"),
    os.environ.get("WATCHTOWER_CLIENT_DIR") or None,
)
