#!/usr/bin/env python3
"""VigiCortex — gate de livraison : tout email/alerte passe par l'agent.

Protocole d'item partagé par les notifieurs (CVE notify.py, disque
disk_alert.py, rapport report_mail.py) :

  stage    : item JSON atomique dans <data>/alerts/pending/<id>.json :
             {id, kind: "cve"|"disk"|"report", hosts, subject, message
              (corps rendu), critical: bool, created_ts, attempts}
  deliver  : envoi approuvé par l'agent — email + ntfy EN PARALLÈLE (D33,
             canaux mail.py / ntfy.py), Matrix (matrix.py) dernier recours
             si les deux lèvent ; audit reviewed_by "agent"
  dismiss  : écarté par l'agent, raison tracée ; audit dismissed
  sla_scan : filet de sécurité — item critical OU âge > SLA_S (défaut 7200 s,
             env VIGICORTEX_ALERT_SLA_S) → envoi automatique avec la mention
             « non révisé par l'agent (SLA) » ; audit reviewed_by "sla"
  heartbeat: le « LLM dispo » — l'agent (job watch) touche
             <data>/alerts/agent_heartbeat à chaque réveil (sub-command
             ``notify.py heartbeat``) ; s'il est plus vieux qu'AGENT_WINDOW_S
             (défaut 1800 s, env VIGICORTEX_AGENT_WINDOW_S), le run envoie
             l'alerte en email direct (repli « LLM indispo → mail classique
             », mention _FALLBACK_TAG) au lieu de la stager. deliver/dismiss
             le rafraîchissent aussi (une action agent = LLM dispo).

Échec de canal → l'item reste pending (attempts + 1, réessayé au run
suivant) ; cap 24 h → abandonné + log (jamais de perte silencieuse — le
rapport quotidien signale via pending_health).

Audit <data>/alerts/audit.json :
  delivered : {id: {ts, via, reviewed_by: "agent"|"sla"|"direct"}}
  dismissed : {id: {ts, reason}}
Rétention 7 j, purgée à l'écriture. Un item livré/écarté est supprimé de
pending/ (la rétention vit dans l'audit).

Pure stdlib. Les canaux (mail.py / matrix.py) sont injectables — jamais
testés en vrai dans les tests.
"""
from __future__ import annotations

import json
import math
import os
import re
import uuid
from datetime import datetime, timezone

# mail/matrix vivent dans le même répertoire : tous les importeurs
# (notify, disk_alert, report_mail, actor, tests) ajoutent hub/alert au
# sys.path avant d'importer gate.
import mail    # noqa: E402
import matrix  # noqa: E402

SLA_S = 7200                       # défaut : un item non révisé depuis 2 h part
CAP_S = 24 * 3600                  # cap de pending avant abandon
AUDIT_TTL_S = 7 * 24 * 3600        # rétention de l'audit (purge à l'écriture)
SLA_TAG = "non révisé par l'agent (SLA)"
_SLA_ENV = "VIGICORTEX_ALERT_SLA_S"
# Repli « LLM indispo → mail classique » : l'agent (job watch) touche
# alerts/agent_heartbeat à chaque réveil ; si ce heartbeat est plus vieux
# qu'AGENT_WINDOW_S, l'agent est considéré indisponible et le run envoie l'item
# en email direct (pas stagié en attente de revue). Le SLA (SLA_S) reste le
# filet de fond : un item déjà stagié part après SLA_S.
HEARTBEAT_FILE = "agent_heartbeat"
AGENT_WINDOW_S = 1800              # défaut : 30 min sans heartbeat = LLM indispo
_AGENT_WINDOW_ENV = "VIGICORTEX_AGENT_WINDOW_S"
_FALLBACK_TAG = "agent indisponible — envoi direct (repli LLM)"
_ALERTS_DIR = "alerts"
_PENDING_DIRNAME = "pending"
_AUDIT_FILE = "audit.json"


def _now_s() -> float:
    return datetime.now(timezone.utc).timestamp()


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def as_num(value, default: float) -> float:
    """Champs numériques lus depuis un JSON (created_ts, ts, attempts,
    first) : coercition float, valeur par défaut en cas de corruption de
    TYPE (chaîne, null, NaN, infini) — le gate (et, via ce helper partagé,
    notify/disk_alert) ne lève jamais d'exception sur une valeur corrompue
    (contrat : le timer et la CLI agent ne s'arrêtent pas, l'item reste
    visible et utilisable)."""
    try:
        n = float(value)
    except (TypeError, ValueError):
        return float(default)
    return n if math.isfinite(n) else float(default)


# ------------------------------------------------------------------ chemins ----
def pending_dir(data_dir: str) -> str:
    return os.path.join(data_dir, _ALERTS_DIR, _PENDING_DIRNAME)


def audit_path(data_dir: str) -> str:
    return os.path.join(data_dir, _ALERTS_DIR, _AUDIT_FILE)


def heartbeat_path(data_dir: str) -> str:
    """Fichier heartbeat « LLM dispo » : touché par l'agent (job watch) à
    chaque réveil (``notify.py heartbeat``), lu par le run pour décider
    staging vs envoi direct (repli « LLM indispo → mail classique »)."""
    return os.path.join(data_dir, _ALERTS_DIR, HEARTBEAT_FILE)


def touch_heartbeat(data_dir: str, now: float | None = None) -> None:
    """L'agent marque sa présence (sub-command heartbeat). Écriture atomique,
    idempotente — un simple horodatage, rien de plus."""
    now = now if now is not None else _now_s()
    _atomic_write(heartbeat_path(data_dir), {"ts": now})


def agent_available(data_dir: str, now: float | None = None,
                    window_s: float | None = None) -> bool:
    """Vrai si le heartbeat LLM est frais (≤ window_s). Absent, plus vieux ou
    corrompu → False (l'agent est considéré indisponible). window_s par défaut
    AGENT_WINDOW_S, env VIGICORTEX_AGENT_WINDOW_S."""
    now = now if now is not None else _now_s()
    if window_s is None:
        window_s = float(_env_int(_AGENT_WINDOW_ENV, AGENT_WINDOW_S))
    try:
        with open(heartbeat_path(data_dir)) as f:
            ts = as_num(json.load(f).get("ts"), 0.0)
    except (OSError, ValueError, json.JSONDecodeError):
        return False
    return (now - ts) <= window_s


_ITEM_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def _item_path(data_dir: str, item_id: str) -> str:
    """L'id est auto-généré (kind-ts-hex) ou fourni par le CLI (opérateur) :
    tout ce qui pourrait sortir de pending/ (slash, point double) est
    refusé — ValueError, attrapée par les lecteurs (_remove, find_pending)."""
    if not isinstance(item_id, str) or not _ITEM_ID_RE.fullmatch(item_id):
        raise ValueError(f"gate : item id invalide : {item_id!r}")
    return os.path.join(pending_dir(data_dir), f"{item_id}.json")


def _valid_id(item_id) -> bool:
    return isinstance(item_id, str) and bool(_ITEM_ID_RE.fullmatch(item_id))


def _file_path(data_dir: str, item: dict) -> str:
    """Chemin du fichier d'un item : dérivé du NOM DE FICHIER (listdir,
    porté par __file) quand il est connu, sinon du champ id VALIDÉ. Le
    champ id JSON, à lui seul, ne pilote jamais le chemin : il est un
    champ de données (un item triché localement peut le fausser) — un id
    malformé ne doit ni faire lever une exception non attrapée dans le
    timer, ni pointer sur un fichier fantôme que la suppression ne
    trouverait pas."""
    name = item.get("__file")
    if isinstance(name, str) and name.endswith(".json") and "/" not in name \
            and ".." not in name:
        return os.path.join(pending_dir(data_dir), name)
    return _item_path(data_dir, item.get("id"))


def _audit_id(item: dict, path: str) -> str:
    """Clé d'audit : le champ id quand il est valide, sinon la tige du
    nom de fichier (jamais de clé vide/trichée)."""
    iid = item.get("id")
    if _valid_id(iid):
        return iid
    return os.path.splitext(os.path.basename(path))[0]


# Contrat de mode du data-dir d'alertes : 2770 (rwxr-s---). Le groupe
# vigicortex DOIT écrire — l'agent (user de l'opérateur, via `sg vigicortex`)
# écrit le heartbeat et les items pending, les timers tournent en
# vigicortex. Un dossier créé à la volée par `makedirs` sans mode, sous
# UMask=027 des unités, atterrit en 750 : le heartbeat est bloqué et le
# repli « LLM indispo → mail classique » est PERMANENT (incident
# 2026-11-20, le tri agent du gated-delivery contourné).
_ALERTS_DIR_MODE = 0o2770


def ensure_dir(path: str, mode: int = _ALERTS_DIR_MODE) -> None:
    """Crée le dossier ET converge son mode (auto-réparation). Chaque
    niveau manquant jusqu'à `path` est créé puis réglé à `mode` — y
    compris `path` s'il existe déjà avec un autre mode (couvre un 750
    hérité sans re-deploy manuel). `path` existant avec le bon mode =
    no-op. Erreur (chmod refuso) → warn, JAMAIS d'exception (contrat :
    le timer et la CLI agent ne s'arrêtent pas)."""
    missing = []
    cur = path
    while cur and not os.path.isdir(cur):
        missing.append(cur)
        cur = os.path.dirname(cur)
    os.makedirs(path, exist_ok=True)
    for d in dict.fromkeys(missing + [path]):
        try:
            if (os.stat(d).st_mode & 0o7777) != mode:
                os.chmod(d, mode)
        except OSError as e:
            print(f"[warn] gate : mode {oct(mode)} sur {d} : {e}")


def _atomic_write(path: str, payload) -> None:
    ensure_dir(os.path.dirname(path))
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(payload, f, ensure_ascii=False)
    os.replace(tmp, path)


# ------------------------------------------------------------------ items ----
def stage(data_dir: str, kind: str, hosts: list[str], subject: str, message: str,
          critical: bool = False, now: float | None = None,
          item_id: str | None = None) -> str:
    """Stage un item en pending/ (écriture atomique). Renvoie l'id de l'item."""
    now = now if now is not None else _now_s()
    item_id = item_id or f"{kind}-{int(now)}-{uuid.uuid4().hex[:6]}"
    item = {"id": item_id, "kind": kind, "hosts": list(hosts or []),
            "subject": subject, "message": message, "critical": bool(critical),
            "created_ts": now, "attempts": 0}
    _atomic_write(_item_path(data_dir, item_id), item)
    return item_id


def list_pending(data_dir: str) -> list[dict]:
    """Tous les items pending (id valide), plus ancien d'abord. Défensif :
    un fichier absent, corrompu, ou à champ id invalide est ignoré avec
    un log (jamais d'exception) ; chaque item renporté porte ``__file``
    (son nom de fichier) — c'est lui qui pilote les chemins, pas le
    champ id JSON."""
    out = []
    d = pending_dir(data_dir)
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return []
    for n in names:
        if not n.endswith(".json"):
            continue
        try:
            with open(os.path.join(d, n)) as f:
                item = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(item, dict):
            if _valid_id(item.get("id")):
                item["__file"] = n
                out.append(item)
            else:
                print(f"[warn] gate : fichier ignoré (id invalide) : {n}")
    out.sort(key=lambda i: as_num(i.get("created_ts"), 0.0))
    return out


def find_pending(data_dir: str, item_id: str) -> dict | None:
    """Item par id (CLI agent). L'id valide le chemin ; l'item renporté
    porte ``__file`` (nom de fichier réel) pour les opérations suivantes."""
    try:
        path = _item_path(data_dir, item_id)
        with open(path) as f:
            item = json.load(f)
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    if not isinstance(item, dict):
        return None
    item["__file"] = os.path.basename(path)
    return item


def _remove_path(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


# ------------------------------------------------------------------ audit ----
def load_audit(data_dir: str) -> dict:
    try:
        with open(audit_path(data_dir)) as f:
            a = json.load(f)
        if isinstance(a, dict):
            a.setdefault("delivered", {})
            a.setdefault("dismissed", {})
            return a
    except (OSError, json.JSONDecodeError):
        pass
    return {"delivered": {}, "dismissed": {}}


def _save_audit(data_dir: str, audit: dict, now: float) -> None:
    """Rétention 7 j, purgée à l'écriture + écriture atomique. Une entrée
    au ts corrompu n'est ni purgée ni fatale : elle reste visible
    (la traçabilité prime)."""
    audit["delivered"] = {k: v for k, v in audit.get("delivered", {}).items()
                          if isinstance(v, dict)
                          and now - as_num(v.get("ts"), now) <= AUDIT_TTL_S}
    audit["dismissed"] = {k: v for k, v in audit.get("dismissed", {}).items()
                          if isinstance(v, dict)
                          and now - as_num(v.get("ts"), now) <= AUDIT_TTL_S}
    _atomic_write(audit_path(data_dir), audit)


def record_delivered(data_dir: str, item_id: str, via: str,
                     reviewed_by: str, now: float | None = None) -> None:
    now = now if now is not None else _now_s()
    audit = load_audit(data_dir)
    audit["delivered"][item_id] = {"ts": now, "via": via, "reviewed_by": reviewed_by}
    _save_audit(data_dir, audit, now)


def record_dismissed(data_dir: str, item_id: str, reason: str,
                     now: float | None = None) -> None:
    now = now if now is not None else _now_s()
    audit = load_audit(data_dir)
    audit["dismissed"][item_id] = {"ts": now, "reason": reason}
    _save_audit(data_dir, audit, now)


# ------------------------------------------------------------------ envoi ----
def _default_send_fn(item: dict):
    """Canal primaire par défaut : email (module mail partagé). Le niveau
    critique ajoute les destinataires VIGICORTEX_CRITICAL_TO."""
    level = "critical" if item.get("critical") else "warn"
    return lambda text, subject: mail.send(subject, text, level=level)


def _attempt(data_dir: str, path: str, item: dict, send_fn=None,
             fallback_post_fn=None, sla: bool = False,
             now: float | None = None) -> str | None:
    """Une tentative de livraison (D33) : email + ntfy EN PARALLÈLE
    (ntfy si NTFY_TOPIC configuré), Matrix dernier recours si les deux
    lèvent — fallback_post_fn = ce dernier recours (injectable). Renvoie
    via ("smtp", "ntfy", "matrix", "smtp+ntfy") ou None (tous les canaux
    down) : l'item reste pending (attempts + 1), ou est abandonné (cap
    24 h, log). Le chemin est celui du FICHIER lu (jamais dérivé du seul
    champ id JSON)."""
    now = now if now is not None else _now_s()
    if send_fn is None:
        send_fn = _default_send_fn(item)
    import channels
    text = str(item.get("message", ""))
    if sla:
        text = f"[{SLA_TAG}]\n\n{text}"
    via_list = channels.deliver_parallel(
        send_fn, text, item.get("subject", "vigicortex"),
        last_resort_fn=fallback_post_fn)
    via = "+".join(via_list) if via_list else None
    if via is None:
        age = now - as_num(item.get("created_ts"), now)
        if age > CAP_S:
            _abandon(path, item, now, age)
        else:
            item["attempts"] = int(as_num(item.get("attempts"), 0)) + 1
            item.pop("__file", None)  # clé interne : jamais sur le disque
            _atomic_write(path, item)
    return via


def _abandon(path: str, item: dict, now: float, age: float) -> None:
    """Abandon (cap 24 h) : suppression du pending + log — jamais de perte
    silencieuse (le rapport quotidien signale via pending_health tant que
    l'item était visible, et la trace reste au journal)."""
    _remove_path(path)
    print(f"[warn] gate : item {_audit_id(item, path)} ({item.get('kind')}) abandonné après "
          f"{age / 3600.0:.0f} h sans canal (cap 24 h) — {item.get('subject')}")


# ------------------------------------------------------------- actions ----
def deliver(data_dir: str, item: dict, send_fn=None, fallback_post_fn=None,
            now: float | None = None) -> str | None:
    """Livraison approuvée par l'agent : email + ntfy en parallèle (D33),
    Matrix dernier recours.
    Succès → audit (reviewed_by "agent") + item retiré de pending/.
    Renvoie via, ou None (canaux down : attempts + 1, ou abandon au cap ;
    item disparu du disque : rien, jamais de récréation du fichier)."""
    try:
        path = _file_path(data_dir, item)
    except ValueError:
        return None
    try:
        with open(path) as f:
            cur = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(cur, dict):
        return None
    touch_heartbeat(data_dir, now)  # l'agent est actif → LLM dispo
    via = _attempt(data_dir, path, cur, send_fn, fallback_post_fn,
                   sla=False, now=now)
    if via:
        record_delivered(data_dir, _audit_id(cur, path), via, "agent", now)
        _remove_path(path)
    return via


def dismiss(data_dir: str, item: dict, reason: str, now: float | None = None) -> bool:
    """Écarte un item (agent) : rien n'est envoyé, audit (raison) +
    item retiré de pending/. Faux si l'item n'est plus en pending."""
    try:
        path = _file_path(data_dir, item)
    except ValueError:
        return False
    try:
        with open(path) as f:
            cur = json.load(f)
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(cur, dict):
        return False
    touch_heartbeat(data_dir, now)  # l'agent est actif → LLM dispo
    record_dismissed(data_dir, _audit_id(cur, path), reason, now)
    _remove_path(path)
    return True


def sla_scan(data_dir: str, send_fn=None, fallback_post_fn=None,
             now: float | None = None) -> list[str]:
    """Filet de sécurité (appelé par notify.py run, même timer 15 min) :
    item critical OU âge > SLA_S → envoi automatique avec la mention
    « non révisé par l'agent (SLA) » (audit reviewed_by "sla"). Échec de
    canal → l'item reste pending, réessayé au run suivant ; cap 24 h →
    abandonné + log. Renvoie les ids livrés."""
    now = now if now is not None else _now_s()
    sla_s = _env_int(_SLA_ENV, SLA_S)
    sent = []
    for item in list_pending(data_dir):
        try:
            path = _file_path(data_dir, item)
        except ValueError:
            continue  # list_pending n'expose que des ids valides — filet
        age = now - as_num(item.get("created_ts"), now)
        if age > CAP_S:
            _abandon(path, item, now, age)
            continue
        if item.get("critical") or age > sla_s:
            via = _attempt(data_dir, path, item, send_fn, fallback_post_fn,
                           sla=True, now=now)
            if via:
                aid = _audit_id(item, path)
                record_delivered(data_dir, aid, via, "sla", now)
                _remove_path(path)
                sent.append(aid)
    return sent
