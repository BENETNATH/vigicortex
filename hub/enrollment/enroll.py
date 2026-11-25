"""Hub enrollment service.

A target VM enrolls itself by POSTing its identity + inventory to /enroll.
It stays 'pending' until an operator (via the agent) approves it, which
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

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel

from vuls_normalize import is_raw_vuls_scan, normalize_vuls_scan
from retention import prune_host_history

# Écriture atomique partagée (audit MOYEN-12) — les JSON de /report sont lus
# en continu (digest, rétention, analyse) : jamais de fichier partiel.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "digest"))
from digest import atomic_write_json  # noqa: E402

# Client sync — bornes de service du /client/file
CLIENT_PATH_RE = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")

# Hostname — devient un NOM DE DOSSIER sous data_dir (POST /report :
# os.path.join(data_dir, hostname)) : la regex est donc un allowlist strict
# de composant de chemin (pas de slash, pas de « .. » en tête, pas de
# deux-points, ≤ 64 caractères). En plus, les noms des DOSSIERS INTERNES du
# data-dir sont réservés : un hostname « alerts »/« analysis »/« _…»
# écraserait les données du hub (state alerte, analyses, caches CVE).
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$")
RESERVED_HOSTNAMES = {"alerts", "analysis"}


def _client_denial(code: int) -> str:
    """Détail du refus des routes à token cible : 401 (token) / 403 (IP
    courante, gate D-S4 — spec 2026-11-23)."""
    if code == 403:
        return "IP non courante pour cette cible (allowlist D-S4)"
    return "missing or invalid bearer token"


def _hostname_error(name: str) -> str | None:
    """None si le hostname est utilisable comme nom de dossier, sinon le
    message d'erreur (400) explicite. Appliquée à /enroll (porte) ET
    re-appliquée à /report (filet : une row héritée d'une migration ou
    insérée à la main ne doit pas écrire hors de data_dir)."""
    if name.lower() in RESERVED_HOSTNAMES or name.startswith("_"):
        return ("hostname réservé : %r est un nom interne du data-dir du hub "
                "(alerts/analysis/_…) — choisir un autre nom" % name)
    if not HOSTNAME_RE.match(name):
        return ("hostname invalide : %r (attendu [A-Za-z0-9][A-Za-z0-9.-]{0,63} "
                "— pas de slash, pas de deux-points, ≤ 64 caractères)" % name)
    return None
CLIENT_FILE_MAX_BYTES = 2 * 1024 * 1024  # 2 Mo par fichier
_TEXT_SUFFIXES = (".sh", ".py", ".service", ".timer", ".conf", ".hcl", ".md", ".txt", ".json")


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


# ------------------------------------------------- anti-abus (rate limit) ----
# Garde-fou anti brute-force de token / d'enrollment spam. En mémoire (process
# unique uvicorn — un restart vide les compteurs, acceptable pour un parc de cibles).
# Les limites sont volontairement GENEREUSES : un collecteur pousse 4 types
# × 96 runs/jour, une IP légitime n'approche jamais ces bornes.
RATE_ENROLL_WINDOW_S = 3600
RATE_AUTHFAIL_WINDOW_S = 900
RATE_POLL_WINDOW_S = 3600
_rate_buckets: dict[str, list[float]] = defaultdict(list)

# ------------------------------------------------- routes admin (audit) -------
# Les routes d'administration (pending/inventory/approve/reject/revoke/
# status) sont protégées en DEUX COUCHES (défense en profondeur) :
#   1. header X-VigiCortex-Admin = VIGICORTEX_ADMIN_SECRET (secret 600 côté
#      hub, posé par le deploy via EnvironmentFile). AUCUNE valeur par
#      défaut : secret absent → 403, mais le service démarre et les routes
#      cibles (/enroll, /report, /client/*, /health) fonctionnent.
#   2. origine loopback (127.0.0.1 / ::1) : l'approval est un acte
#      d'opérateur fait SUR le hub. Même un secret fuité (history shell,
#      log, capture d'écran) ne doit pas permettre l'auto-approbation
#      depuis le réseau. VIGICORTEX_ADMIN_LOOPBACK_ONLY=0 n'existe que pour
#      les tests unitaires (TestClient, origine « testclient ») — jamais prod.
ADMIN_LOOPBACK_HOSTS = ("127.0.0.1", "::1")


def _admin_allowed(request: Request, header_value: str) -> bool:
    """True si ET seulement si les deux couches passent (secret + loopback)."""
    secret = os.environ.get("VIGICORTEX_ADMIN_SECRET", "")
    if not secret or not header_value:
        return False
    if not hmac.compare_digest(secret.encode(), header_value.encode()):
        return False
    if os.environ.get("VIGICORTEX_ADMIN_LOOPBACK_ONLY", "1") == "1":
        host = request.client.host if request.client else None
        if host not in ADMIN_LOOPBACK_HOSTS:
            return False
    return True


def _require_admin(request: Request,
                   x_vigicortex_admin: str = Header(default="")) -> None:
    """Dépendance FastAPI des routes admin : 403 si une couche échoue.
    (x_vigicortex_admin → header « x-vigicortex-admin », insensible à la
    casse ; jamais de secret par défaut.)"""
    if not _admin_allowed(request, x_vigicortex_admin):
        raise HTTPException(
            status_code=403,
            detail="admin access denied — header secret requis (et origine "
                   "loopback : l'administration se fait sur le hub)",
        )


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _rate_hit(key: str, max_events: int, window_s: float) -> bool:
    """Enregistre un événement ; True si la limite est dépassée (→ 429)."""
    now = time.time()
    bucket = _rate_buckets[key]
    bucket.append(now)
    cutoff = now - window_s
    while bucket and bucket[0] < cutoff:
        bucket.pop(0)
    return len(bucket) > max_events


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _write_reconcile_trigger(action: str) -> None:
    """V1 (spec 2026-11-23 gateway-log-hardening) : à l'approve/revoke,
    l'app (non-root) écrit le trigger que le path unit ROOT regarde
    (vigicortex-gateway-reconcile.path) → oneshot reconcile + reload nginx.
    Best-effort : un échec d'écriture ne doit JAMAIS casser l'approve/revoke
    (le timer périodique de 5 min est le filet de sécurité). Chemin absent
    (env non posée, tests) = pas de trigger."""
    path = os.environ.get("VIGICORTEX_RECONCILE_TRIGGER", "")
    if not path:
        return
    try:
        with open(path, "w") as f:
            f.write("%s %s\n" % (_utcnow(), action))
    except OSError:
        pass


def retention_days() -> float:
    """Fenêtre de rétention de l'historique horodaté (défaut 7 j, alignée
    sur la rétention Loki). Configurables via VIGICORTEX_RETENTION_DAYS."""
    try:
        return float(os.environ.get("VIGICORTEX_RETENTION_DAYS", "7"))
    except ValueError:
        return 7.0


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


def _manifest_sign_key() -> str | None:
    """Chemin de la clé privée Ed25519 dédiée au manifeste client (S1 — spec
    2026-11-23 client-manifest-signing) : env VIGICORTEX_CLIENT_MANIFEST_KEY
    (posée par le systemd unit ; générée idempotemment par deploy/hub-deploy.sh
    — hub/tls/client-manifest.key, 600, HORS git, jamais dans les secrets
    partagés avec les cibles). Injectée par monkeypatch en test. Absente ou
    illisible -> None : le manifeste est servi SANS signature (les cibles
    récentes le refusent — contrat S2, fail-closed) et le deploy loggue un
    avertissement.
    """
    path = os.environ.get("VIGICORTEX_CLIENT_MANIFEST_KEY", "")
    if path and os.path.isfile(path):
        return path
    return None


def _sign_manifest(body: bytes) -> str | None:
    """Signature Ed25519 du body EXACT du manifeste (base64) — `openssl
    pkeyutl -sign -rawin` (aucune dépendance tierce : le venv hub ne porte
    pas de librairie de crypto, openssl est déjà un prérequis dur du deploy).
    Déterministe : même clé + même body -> même signature (Ed25519, RFC 8032).
    None si clé absente ou openssl en échec -> manifeste servi sans signature.
    """
    path = _manifest_sign_key()
    if path is None:
        return None
    with tempfile.TemporaryDirectory() as td:
        body_p = os.path.join(td, "body")
        sig_p = os.path.join(td, "sig")
        with open(body_p, "wb") as f:
            f.write(body)
        r = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin",
             "-inkey", path, "-in", body_p, "-out", sig_p],
            capture_output=True, timeout=30,
        )
        if r.returncode != 0:
            return None
        with open(sig_p, "rb") as f:
            return base64.b64encode(f.read()).decode("ascii")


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
        "log_user": d["log_user"] if "log_user" in d.keys() else None,
        "log_pass": d["log_pass"] if "log_pass" in d.keys() else None,
        "log_salt": d["log_salt"] if "log_salt" in d.keys() else None,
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
        CREATE TABLE IF NOT EXISTS audit (
            ts TEXT NOT NULL,
            action TEXT NOT NULL,
            enroll_id TEXT,
            hostname TEXT,
            detail TEXT
        );
        """
    )
    # V2 (spec 2026-11-23 gateway-log-hardening) : identité log par cible —
    # user vc-<hostname> + pass aléatoire fort + sel (16 caractères). Le sel
    # est conservé en DB pour que le htpasswd gateway ($6$) soit
    # DÉTERMINISTE (re-run du reconcile = zéro diff, V4). Migration
    # additive : les DB existantes n'ont pas les colonnes → ALTER TABLE.
    _cols = {r[1] for r in conn.execute("PRAGMA table_info(enrollments)")}
    for _col in ("log_user", "log_pass", "log_salt"):
        if _col not in _cols:
            conn.execute("ALTER TABLE enrollments ADD COLUMN %s TEXT" % _col)
    conn.commit()
    conn.close()

    def _audit(conn: sqlite3.Connection, action: str, enroll_id: str | None,
                hostname: str | None, detail: str = "") -> None:
        # Journal d'audit : qui a fait quoi, quand (bug 14/11 : un re-enroll
        # + approbation + révocation silencieux avait cassé le token d'un
        # client approuvé sans laisser de trace interrogeable).
        try:
            conn.execute(
                "INSERT INTO audit (ts, action, enroll_id, hostname, detail) VALUES (?, ?, ?, ?, ?)",
                (_utcnow(), action, enroll_id, hostname, detail),
            )
        except Exception:
            pass  # l'audit ne doit jamais faire échouer l'action

    @app.post("/enroll", status_code=202)
    def enroll(req: EnrollRequest, request: Request):
        # Hostname = futur nom de dossier sous data_dir : allowlist strict
        # (pas de « ../../opt/x », pas de « alerts »/« _…» réservés) —
        # un refus ici protège /report (le hostname y est re-vérifié).
        hostname_err = _hostname_error(req.hostname)
        if hostname_err is not None:
            raise HTTPException(status_code=400, detail=hostname_err)
        # Anti-spam : l'enrollment est un acte rare (1× par cible) — au-delà
        # de 10/heure depuis une même IP, c'est du brute-force ou du bruit.
        if _rate_hit(f"enroll:{_client_ip(request)}",
                     _env_int("VIGICORTEX_RATE_ENROLL_MAX", 10), RATE_ENROLL_WINDOW_S):
            raise HTTPException(status_code=429, detail="too many enrollments from this IP")
        # Un hostname déjà approuvé ne peut PAS se ré-enroller en doublon :
        # l'approbation d'une seconde row émettrait un second token vivant pour
        # le même host, et sa révocation casserait le client (bug 14/11).
        # Rotation volontaire = révoquer l'enrollment existant d'abord.
        # On ne retourne JAMAIS l'id de la row existante : /enroll/{id}/status
        # expose le token d'une row approuvée.
        with get_db() as conn:
            dup = conn.execute(
                "SELECT id FROM enrollments WHERE hostname=? AND status='approved'",
                (req.hostname,),
            ).fetchone()
        if dup is not None:
            raise HTTPException(
                status_code=409,
                detail="hostname already enrolled and approved — revoke the existing enrollment first",
            )
        enroll_id = secrets.token_hex(16)
        with get_db() as conn:
            _audit(conn, "enroll", enroll_id, req.hostname)
            conn.execute(
                """
                INSERT INTO enrollments
                    (id, hostname, ip, os_info, services, containers, logs, propose, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    enroll_id,
                    req.hostname,
                    # V0 (spec 2026-11-23 gateway-log-hardening) : l'IP stockée
                    # est celle RÉELLE de connexion (scope ASGI) — pas le req.ip
                    # auto-déclaré par le client (spoofable). Usage :
                    # audit/trace (l'allowlist gateway repose sur le hostname
                    # résolu, pas sur ce champ).
                    _client_ip(request),
                    json.dumps(req.os_info),
                    json.dumps(req.services),
                    json.dumps(req.containers),
                    json.dumps(req.logs),
                    json.dumps(req.propose),
                    _utcnow(),
                ),
            )
        return {"id": enroll_id, "status": "pending"}

    @app.get("/health")
    def health():
        """OUVERT (sans auth) : preflight du bootstrap cible + smoke du
        hub. Ne révèle rien (pas d'inventaire, pas de statut d'enrollment)
        — les routes admin sont protégées (header secret + loopback)."""
        return {"ok": True, "service": "vigicortex-enrollment"}

    @app.get("/pending")
    def pending(_=Depends(_require_admin)):
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM enrollments WHERE status='pending' ORDER BY created_at"
            ).fetchall()
        return {"pending": [_row(r) for r in rows]}

    @app.post("/enroll/{enroll_id}/approve")
    def approve(enroll_id: str, _=Depends(_require_admin)):
        with get_db() as conn:
            row = _get_pending_row(conn, enroll_id)
            # Un seul token vivant par hostname : approuver une seconde row
            # pour un host déjà approuvé est une rotation INCONSCIENTE (le
            # client garderait l'ancien token ou, pire, recevrait le nouveau
            # juste avant qu'on révoque l'ancienne row — bug 14/11).
            dup = conn.execute(
                "SELECT id FROM enrollments WHERE hostname=? AND status='approved' AND id<>?",
                (row["hostname"], enroll_id),
            ).fetchone()
            if dup is not None:
                raise HTTPException(
                    status_code=409,
                    detail=f"hostname {row['hostname']} already has an approved enrollment ({dup['id'][:8]}…) — revoke it first",
                )
            token = secrets.token_urlsafe(32)
            # V2 (spec 2026-11-23) : identité log par cible — user
            # vc-<hostname> + pass aléatoire fort + sel 16 caractères
            # (sel en DB → htpasswd $6$ déterministe au reconcile).
            from gateway_reconcile import generate_identity
            log_user, log_pass, log_salt = generate_identity(row["hostname"])
            _audit(conn, "approve", enroll_id, row["hostname"])
            conn.execute(
                "UPDATE enrollments SET status='approved', token=?, log_user=?,"
                " log_pass=?, log_salt=?, decided_at=? WHERE id=?",
                (token, log_user, log_pass, log_salt, _utcnow(), row["id"]),
            )
        _write_reconcile_trigger("approve")
        return {"id": enroll_id, "status": "approved", "token": token}

    @app.post("/enroll/{enroll_id}/reject")
    def reject(enroll_id: str, _=Depends(_require_admin)):
        with get_db() as conn:
            row = _get_pending_row(conn, enroll_id)
            _audit(conn, "reject", enroll_id, row["hostname"])
            conn.execute(
                "UPDATE enrollments SET status='rejected', decided_at=? WHERE id=?",
                (_utcnow(), row["id"]),
            )
        return {"id": enroll_id, "status": "rejected"}

    @app.post("/enroll/{enroll_id}/revoke")
    def revoke(enroll_id: str, _=Depends(_require_admin)):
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
            _audit(conn, "revoke", enroll_id, row["hostname"],
                   detail="token + identité log détruits — le client poussera "
                          "401 jusqu'à ré-enrollment")
            # V2 : l'identité log est détruite avec le token (attribuabilité :
            # une cible révoquée n'a plus AUCUN accès au gateway).
            conn.execute(
                "UPDATE enrollments SET status='revoked', token=NULL, log_user=NULL,"
                " log_pass=NULL, log_salt=NULL, decided_at=? WHERE id=?",
                (_utcnow(), row["id"]),
            )
        _write_reconcile_trigger("revoke")
        return {"id": enroll_id, "status": "revoked"}

    @app.get("/enroll/{enroll_id}/status")
    def status(enroll_id: str, _=Depends(_require_admin)):
        # Admin (opérateur, sur le hub) — la CIBLE utilise /poll (ci-dessous)
        # pour recevoir son token : elle n'a pas le header admin, et la
        # capacité de /poll est l'id d'enrollment (128 bits, non énumérables).
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM enrollments WHERE id=?", (enroll_id,)
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="enrollment not found")
        out = {"id": enroll_id, "status": row["status"]}
        if row["status"] == "approved" and row["token"]:
            out["token"] = row["token"]
            # V2 : l'identité log par cible (livrée avec le token)
            if row["log_user"]:
                out["log_user"] = row["log_user"]
                out["log_pass"] = row["log_pass"]
        return out

    @app.get("/enroll/{enroll_id}/poll")
    def poll(enroll_id: str, request: Request):
        """CÔTÉ CIBLE (sans header admin) : le client y poll son état jusqu'à
        approbation et reçoit le bearer. La capacité est l'id (32 hex =
        128 bits de secrets.token_hex — non énumérables) + rate limit par IP
        (polling légitime : 1 req / 5 s / h = ~720/h, borne très généreuse
        à 3600). Sans ce route, le modèle push livrerait JAMAIS le token
        (aucune connexion entrante vers la cible)."""
        if _rate_hit(f"poll:{_client_ip(request)}",
                     _env_int("VIGICORTEX_RATE_POLL_MAX", 3600), RATE_POLL_WINDOW_S):
            raise HTTPException(status_code=429, detail="too many status polls from this IP")
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM enrollments WHERE id=?", (enroll_id,)
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="enrollment not found")
        out = {"id": enroll_id, "status": row["status"]}
        if row["status"] == "approved" and row["token"]:
            out["token"] = row["token"]
            # V2 : le poll (route CIBLE) livre l'identité log avec le token —
            # la cible l'enregistre dans agent.conf (600) et l'Alloy pousse
            # avec sa propre identité (gateway 401 sinon).
            if row["log_user"]:
                out["log_user"] = row["log_user"]
                out["log_pass"] = row["log_pass"]
        return out

    @app.get("/inventory")
    def inventory(_=Depends(_require_admin)):
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM enrollments WHERE status='approved' ORDER BY hostname"
            ).fetchall()
        out = [_row(r) for r in rows]
        for d in out:
            d.pop("token", None)      # never leak tokens in the inventory
            d.pop("log_pass", None)   # V4 : jamais le pass log en clair
        return {"inventory": out}

    def _ip_gate_ok(request: Request, hostname: str) -> bool:
        """V3 / D-S4 (spec 2026-11-23, optionnel — actif par défaut en prod) :
        les routes à token cible n'acceptent que l'IP COURANTE de la cible —
        le hostname est résolu (DNS local) avec repli last-known-good depuis
        l'état du reconcile gateway (env VIGICORTEX_GATEWAY_STATE). Échec
        total → fail-closed. VIGICORTEX_TARGET_IP_GATING=0 le désactive
        (suite unitaire / tests ; la prod reste à 1)."""
        if os.environ.get("VIGICORTEX_TARGET_IP_GATING", "1") != "1":
            return True
        from gateway_reconcile import current_ip
        client_ip = _client_ip(request)
        if client_ip == "unknown":
            return False
        ip = current_ip(hostname,
                        lkg_path=os.environ.get("VIGICORTEX_GATEWAY_STATE", ""))
        return ip == client_ip

    @app.post("/report")
    def report(req: ReportRequest | None = None, authorization: str = Header(default=""),
               request: Request = None):
        if not authorization.startswith("Bearer "):
            if _rate_hit(f"authfail:{_client_ip(request)}",
                         _env_int("VIGICORTEX_RATE_AUTHFAIL_MAX", 20), RATE_AUTHFAIL_WINDOW_S):
                raise HTTPException(status_code=429, detail="too many failed attempts")
            raise HTTPException(status_code=401, detail="missing bearer token")
        token = authorization[len("Bearer "):]
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM enrollments WHERE token=? AND status='approved'", (token,)
            ).fetchone()
        if row is None:
            if _rate_hit(f"authfail:{_client_ip(request)}",
                         _env_int("VIGICORTEX_RATE_AUTHFAIL_MAX", 20), RATE_AUTHFAIL_WINDOW_S):
                raise HTTPException(status_code=429, detail="too many failed attempts")
            raise HTTPException(status_code=401, detail="unknown or unapproved token")
        hostname = row["hostname"]
        # V3 / D-S4 : IP courante de la cible (résolution + LKG) — 403 sinon.
        if not _ip_gate_ok(request, hostname):
            raise HTTPException(status_code=403,
                                detail="IP non courante pour cette cible (allowlist D-S4)")
        if req is None or not req.type:
            return {"ok": True, "hostname": hostname, "path": None}
        # Filet (même validation que /enroll) : le hostname vient de la row
        # (DB) — une row héritée d'une migration ou insérée à la main ne doit
        # pas écrire hors de data_dir.
        hostname_err = _hostname_error(hostname)
        if hostname_err is not None:
            raise HTTPException(status_code=400, detail=hostname_err)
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
        # CHANGE-ONLY côté hub : state/disk sont poussés à chaque run (96×/j)
        # mais ne CHANGENT que quelques fois par jour — l'historique horodaté
        # n'est écrit QUE si le contenu diffère du dernier (même règle que
        # vuls-<ts>.json côté detect.py). latest.json est TOUJOURS réécrit :
        # son mtime est le témoin de fraîcheur (analyze.freshness_section).
        latest_path = os.path.join(host_dir, f"{safe_type}.latest.json")
        prev = None
        try:
            with open(latest_path) as f:
                prev = json.load(f)
        except (OSError, json.JSONDecodeError):
            pass
        path = None
        if payload != prev:
            path = os.path.join(host_dir, f"{safe_type}-{ts}.json")
            atomic_write_json(path, payload)
        atomic_write_json(latest_path, payload)
        # Retention (best effort) : borne la fenêtre d'historique
        # <type>-<ts>.json de cette cible à CHAQUE push (garantie always-on ;
        # le timer vigicortex-retention est le filet de sécurité).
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
    def _client_authorized(authorization: str, request: Request = None) -> tuple[bool, int]:
        """(ok, code) : 200 si le bearer est valide ET l'IP courante de la
        cible (gate D-S4), sinon (False, 401) token inconnu/absent ou
        (False, 403) IP non courante (V3, spec 2026-11-23)."""
        if not authorization.startswith("Bearer "):
            _rate_hit(f"authfail:{_client_ip(request)}",
                      _env_int("VIGICORTEX_RATE_AUTHFAIL_MAX", 20), RATE_AUTHFAIL_WINDOW_S)
            return False, 401
        token = authorization[len("Bearer "):]
        with get_db() as conn:
            row = conn.execute(
                "SELECT hostname FROM enrollments WHERE token=? AND status='approved'",
                (token,)
            ).fetchone()
        if row is None:
            _rate_hit(f"authfail:{_client_ip(request)}",
                      _env_int("VIGICORTEX_RATE_AUTHFAIL_MAX", 20), RATE_AUTHFAIL_WINDOW_S)
            return False, 401
        if not _ip_gate_ok(request, row["hostname"]):
            return False, 403
        return True, 200

    def _client_dir_ready() -> str | None:
        if not client_dir or not os.path.isdir(client_dir):
            raise HTTPException(status_code=503, detail="client sync non configuré sur ce hub")
        return client_dir

    @app.get("/client/manifest")
    def client_manifest(authorization: str = Header(default=""), request: Request = None):
        ok, code = _client_authorized(authorization, request)
        if not ok:
            raise HTTPException(status_code=code, detail=_client_denial(code))
        cdir = _client_dir_ready()
        files = _client_tree(cdir)
        # S1 (spec 2026-11-23 client-manifest-signing) : signature du body
        # EXACT servi — sérialisation déterministe (sort_keys + séparateurs
        # compacts) de rev+files. Le champ « signature » est ajouté APRÈS : il
        # n'est pas couvert par lui-même. La cible ré-duit le body signé de la
        # réponse (pop « signature » + même sérialisation) et vérifie CONTRE LA
        # CLÉ PUBLIQUE ÉPINGLÉE ($CONF_DIR/client-manifest.pub, posée par le
        # bootstrap, 600) AVANT tout téléchargement — en plus du TLS épinglé
        # (signature = intégrité manifeste → émetteur, pas transport).
        manifest_body = {"rev": _client_rev(files), "files": files}
        signature = _sign_manifest(
            json.dumps(manifest_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        payload = dict(manifest_body)
        if signature is not None:
            payload["signature"] = signature
        return payload

    @app.get("/client/file")
    def client_file(path: str, authorization: str = Header(default=""), request: Request = None):
        ok, code = _client_authorized(authorization, request)
        if not ok:
            raise HTTPException(status_code=code, detail=_client_denial(code))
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
    os.environ.get("VIGICORTEX_DB", "./vigicortex.db"),
    os.environ.get("VIGICORTEX_DATA_DIR", "./data"),
    os.environ.get("VIGICORTEX_CLIENT_DIR") or None,
)
