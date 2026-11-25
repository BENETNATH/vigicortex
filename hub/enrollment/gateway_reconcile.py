"""Reconcile du gateway logs — spec 2026-11-23 gateway-log-hardening (option A).

Logique PURE (testable) : depuis l'ensemble des cibles approuvées, résout
leurs hostnames (résolveur INJECTABLE) → IP, régénère :
  - allowlist.conf          nginx access phase : allow <ips> ; deny all
  - htpasswd_source         une entrée $6$ sha512_crypt par cible approuvée
                            (+ le seed partagé du bootstrap, tel quel)
  - .reconcile-state.json   last-known-good hostname → IP
Aucune dépendance additionnelle : stdlib uniquement (hashlib, json, os,
socket, sqlite3, subprocess). sha512_crypt ($6$, 5000 rounds par défaut) est
implémenté ici en pure stdlib — format natif nginx/crypt(3) — et sa
conformité est prouvée par oracles indépendants dans
test_gateway_reconcile.py (vecteurs glibc + `openssl passwd -6` byte-identique).

Le RELOAD nginx et l'exécution sont portés par systemd (root) :
  - vigicortex-gateway-reconcile.service : oneshot — ce module (CLI) puis
    recopie des fichiers dans le conteneur + `nginx -s reload` ;
  - vigicortex-gateway-reconcile.path    : déclenché par le trigger écrit par
    l'app (non-root) à chaque approve/revoke ;
  - vigicortex-gateway-reconcile.timer   : périodique (5 min) pour le drift
    d'IP des cibles (DHCP — les IP stockées ne sont pas fiables, le nom l'est).
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys

# Nom de l'identifiant basic-auth d'une cible (V2) : vc-<hostname>.
USER_PREFIX = "vc-"

# Fichiers du dossier gateway (le dossier est celui passé en --dir / VIGICORTEX_GATEWAY_DIR).
ALLOWLIST_FILE = "allowlist.conf"
HTPASSWD_FILE = "htpasswd_source"
SEED_FILE = "htpasswd.bootstrap"
STATE_FILE = ".reconcile-state.json"

# Alphabet de sel standard crypt (64 caractères ; sel = 16 caractères max).
_SALT_ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_BTO6 = _SALT_ALPHABET


# --------------------------------------------------- sha512_crypt ($6$) ------
# Transcription du glibc crypt/sha512-crypt.c (U. Drepper) : l'algorithme est
# vérifié ligne à ligne contre le C, et l'encodage final contre les vecteurs
# de la suite de test glibc (sha512c-test.c) + openssl (voir le test).
#
# Encodage 24 bits → 4 caractères : v = (b2<<16)|(b1<<8)|b0, les caractères
# sortent du LSB (bto64[v & 0x3f], v >>= 6) — c'est la formule du
# __b64_from_24bit de glibc ; le groupe final (0, 0, digest[63], n=2) n'a de
# sens QUE en LSB-first.
_ORDER = [
    (0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4),
    (47, 5, 26), (6, 27, 48), (28, 49, 7), (50, 8, 29), (9, 30, 51),
    (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13), (56, 14, 35),
    (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19),
    (62, 20, 41),
]


def _b64_24(b2: int, b1: int, b0: int, n: int) -> str:
    v = (b2 << 16) | (b1 << 8) | b0
    return "".join(_BTO6[(v >> s) & 0x3F] for s in (0, 6, 12, 18))[:n]


def sha512_crypt(password: str, salt: str, rounds: int = 5000) -> str:
    """$6$ sha512_crypt en pure stdlib (hashlib).

    password : le pass en clair (encodé UTF-8, longueur en octets).
    salt     : 16 caractères max (tronqué), alphabet crypt standard.
    rounds   : 5000 par défaut (sans préfixe rounds= dans la sortie,
               conformément au format ; un rounds explicite != 5000 émet
               `$6$rounds=N$salt$hash`).
    """
    import hashlib

    key = password.encode("utf-8")
    saltb = salt.encode("ascii")[:16]
    key_len, salt_len = len(key), len(saltb)

    # ctx = SHA512(key + salt) ; alt = SHA512(key + salt + key)
    ctx = hashlib.sha512()
    ctx.update(key)
    ctx.update(saltb)
    alt = hashlib.sha512(key + saltb + key).digest()
    # un octet d'alt par octet de key
    cnt = key_len
    while cnt > 64:
        ctx.update(alt)
        cnt -= 64
    ctx.update(alt[:cnt])
    # représentation binaire de len(key) : chaque 1 → alt, chaque 0 → key
    cnt = key_len
    while cnt > 0:
        ctx.update(alt if (cnt & 1) else key)
        cnt >>= 1
    result = ctx.digest()

    # séquence P = SHA512(key × key_len)[:key_len]
    t = hashlib.sha512()
    for _ in range(key_len):
        t.update(key)
    p_bytes = (t.digest() * ((key_len + 63) // 64))[:key_len]

    # séquence S = SHA512(salt × (16 + result[0]))[:salt_len]
    t = hashlib.sha512()
    for _ in range(16 + result[0]):
        t.update(saltb)
    s_bytes = (t.digest() * ((salt_len + 63) // 64))[:salt_len]

    # boucle de rounds
    for cnt in range(rounds):
        h = hashlib.sha512()
        if cnt & 1:
            h.update(p_bytes)
        else:
            h.update(result)
        if cnt % 3 != 0:
            h.update(s_bytes)
        if cnt % 7 != 0:
            h.update(p_bytes)
        if cnt & 1:
            h.update(result)
        else:
            h.update(p_bytes)
        result = h.digest()

    out = [_b64_24(result[a], result[b], result[c], 4) for a, b, c in _ORDER]
    out.append(_b64_24(0, 0, result[63], 2))
    body = "".join(out)
    if rounds == 5000:
        return "$6$%s$%s" % (saltb.decode("ascii"), body)
    return "$6$rounds=%d$%s$%s" % (rounds, saltb.decode("ascii"), body)


def generate_identity(hostname: str) -> tuple[str, str, str]:
    """Identité log par cible (V2) : user vc-<hostname> + pass aléatoire fort
    (secrets.token_urlsafe(24) ≈ 32 octets) + sel de 16 caractères. Le sel est
    conservé en DB → le htpasswd est DÉTERMINISTE (V4 idempotence)."""
    salt = "".join(secrets.choice(_SALT_ALPHABET) for _ in range(16))
    return USER_PREFIX + hostname, secrets.token_urlsafe(24), salt


# ------------------------------------------------------------- noyau V1 ------
def reconcile(approved, hub_ip: str, resolve, lkg: dict | None = None,
              extra_ips=(), hub_hostname: str = "") -> tuple[list[str], dict, list[str]]:
    """Noyau PUR (spec V1) : depuis l'ensemble approuvé, résout les hostnames
    → IP et produit l'allowlist.

    approved   : iterable de hostnames approuvés (doublons tolérés).
    hub_ip     : l'IP du hub (toujours autorisée — le hub est sa propre cible).
    resolve    : callable hostname → ip (lève une exception ou renvoie une
                 valeur falsy en cas d'échec) — injectable (tests).
    lkg        : dict hostname → ip last-known-good (état du run précédent) ;
                 None = état vide.
    extra_ips  : IPs supplémentaires TOUJOURS autorisées (loopback — la
                 décision appartient à l'appelant/writer, pas au noyau : la
                 sortie du noyau est « exactement » approuvées + hub).
    hub_hostname : nom d'hôte du hub (hub-as-target, D-S4) — inscrit dans
                 l'état LKG avec hub_ip : son autorésolution peut échouer
                 (loopback dans /etc/hosts) et un état vide le bloquerait
                 en 403 sur la gate IP. Vide = comportement antérieur.

    Retourne (ips_triés, nouvel_lkg, avertissements).
    """
    extra_ips = tuple(extra_ips or ())
    lkg = dict(lkg or {})
    ips: set[str] = set()
    new_lkg: dict[str, str] = {}
    warnings: list[str] = []
    for host in sorted(set(approved)):
        try:
            ip = resolve(host)
        except Exception:
            ip = None
        if ip:
            new_lkg[host] = ip
            ips.add(ip)
        elif host in lkg:
            # coupure transitoire : on ne fait pas tomber la cible
            new_lkg[host] = lkg[host]
            ips.add(lkg[host])
            warnings.append(
                "résolution de %s en échec — last-known-good %s conservé"
                % (host, lkg[host]))
        else:
            # jamais d'IP connue : omission + avertissement (pas de drop
            # silencieux — le opérateur peut alerter)
            warnings.append(
                "résolution de %s en échec et aucune IP connue — cible omise "
                "de l'allowlist" % host)
    if hub_hostname:
        # Hub-as-target (D-S4) : le hub est sa propre cible, et son
        # autorésolution peut échouer (loopback dans /etc/hosts) —
        # l'inscrire dans l'état avec son IP réelle, sinon la gate IP
        # (current_ip → repli LKG) le bloquerait en 403 sur un état vide.
        new_lkg[hub_hostname] = hub_ip
    ips.add(hub_ip)
    for ip in extra_ips:
        ips.add(ip)
    return sorted(ips), new_lkg, warnings


def render_allowlist(ips) -> str:
    """Contenu EXACT de allowlist.conf : une directive par ligne, deny all."""
    lines = ["allow %s;" % ip for ip in ips]
    lines.append("deny all;")
    return "\n".join(lines) + "\n"


def build_htpasswd(rows, seed_lines: str = "") -> str:
    """Contenu de htpasswd_source : les lignes du seed (pré-hachées, intactes)
    puis UNE entrée `user:$6$salt$hash` par cible approuvée. rows : iterable
    (user, salt, password) — le pass en clair n'apparaît JAMAIS dans le
    résultat (V4)."""
    out = seed_lines if seed_lines.endswith("\n") or not seed_lines \
        else seed_lines + "\n"
    for user, salt, password in rows:
        out += "%s:%s\n" % (user, sha512_crypt(password, salt))
    return out


# ------------------------------------------------------------------- état ----
def load_state(path: str) -> dict:
    """L'État last-known-good (fichier JSON {hostname: ip}) ; {} si absent ou
    illisible (jamais d'échec pour un état manquant)."""
    try:
        with open(path) as f:
            d = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    return d if isinstance(d, dict) else {}


def _atomic_write(path: str, text: str) -> None:
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _write_inplace(path: str, text: str) -> None:
    """Écrit EN PLACE (même inode) : réservé aux fichiers BIND-MOUNTÉS dans
    le conteneur gateway (allowlist.conf, htpasswd_source). os.replace()
    créerait un NOUVEAU inode et le bind mount continuerait à servir le
    fichier du startup du conteneur, quoi qu'on écrive — drift silencieux
    (vu le 24/11 : allowlist périmée servie malgré N reconciles OK)."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())


def write_outputs(out_dir: str, allowlist_text: str, htpasswd_text: str,
                  state: dict) -> None:
    """Écrit allowlist.conf + htpasswd_source (EN PLACE — bind mount, voir
    _write_inplace) + l'état (JSON trié, atomique : re-run = zéro diff, V4)."""
    _write_inplace(os.path.join(out_dir, ALLOWLIST_FILE), allowlist_text)
    _write_inplace(os.path.join(out_dir, HTPASSWD_FILE), htpasswd_text)
    _atomic_write(os.path.join(out_dir, STATE_FILE),
                  json.dumps(state, indent=2, sort_keys=True) + "\n")


# ------------------------------------------------------------- résolution ----
def resolve_hostname(hostname: str) -> str:
    """Résolution de production : le DNS local (socket.gethostbyname).

    Le loopback (127.0.0.0/8) n'est JAMAIS l'IP courante d'une cible :
    /etc/hosts (cloud-init) mappe le propre nom de l'hôte vers 127.0.1.1 et
    nsswitch (files d'abord) sert cette entrée AVANT le DNS — sur le hub,
    son propre nom ne « résout » donc qu'en 127.0.1.1, jamais l'IP réseau, et
    le gate D-S4 comparerait l'IP réelle de la cible (192.0.2.x) à
    127.0.1.1 → 403 permanent. Résultat loopback = artefact local, levé en
    échec de résolution : l'appelant bascule sur le last-known-good (et
    reste fail-closed si l'état est vide)."""
    ip = socket.gethostbyname(hostname)
    if ip.startswith("127."):
        raise OSError(
            "résolution loopback (%s) pour %s — /etc/hosts, pas l'IP cible"
            % (ip, hostname))
    return ip


def current_ip(hostname: str, resolve=None, lkg_path: str = "") -> str | None:
    """IP COURANTE de hostname (V3) : résolution, repli last-known-good (fichier
    d'état du reconcile). None si jamais connue → fail-closed côté appelant."""
    resolve = resolve or resolve_hostname
    try:
        ip = resolve(hostname)
    except Exception:
        ip = None
    if ip:
        return ip
    state = load_state(lkg_path) if lkg_path else {}
    return state.get(hostname)


def _run_cmd(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10)


def docker_bridge_ips(run=_run_cmd) -> list[str]:
    """IP passerelles des réseaux docker bridge (vue côté HÔTE), triées.

    Le flux hôte → port publié passe par le proxy utilisateur de docker : il
    arrive dans le conteneur gateway avec pour source l'IP passerelle du
    bridge (172.x.x.1) — PAS 127.0.0.1. Les smokes du hub (curl 127.0.0.1:8792)
    et les cibles qui poussent depuis le hub doivent donc être dans
    l'allowlist (sinon `deny all` les bloquerait — le htpasswd n'y est
    jamais consulté, la phase access passe avant le basic auth).
    [] si docker est indisponible (repli : l'interface docker0 ; un hub sans
    docker n'a pas de gateway docker).
    """
    ips: set[str] = set()
    try:
        out = run(["docker", "network", "ls", "--filter", "driver=bridge",
                   "--format", "{{.Name}}"])
        if out.returncode == 0:
            for name in out.stdout.split():
                r = run(["docker", "network", "inspect", name, "--format",
                         "{{(index .IPAM.Config 0).Gateway}}"])
                gw = r.stdout.strip()
                if gw and gw[0].isdigit():
                    ips.add(gw)
    except (OSError, subprocess.SubprocessError):
        pass
    if not ips:
        try:
            out = run(["ip", "-4", "-o", "addr", "show", "docker0"])
            if out.returncode == 0:
                for line in out.stdout.splitlines():
                    parts = line.split()
                    for i, p in enumerate(parts):
                        if p == "inet" and i + 1 < len(parts):
                            ips.add(parts[i + 1].split("/", 1)[0])
        except (OSError, subprocess.SubprocessError):
            pass
    return sorted(ips)


# -------------------------------------------------------------------- CLI ----
def _read_approved(db_path: str) -> tuple[list[str], list[tuple[str, str, str]]]:
    """(hostnames, [(user, salt, pass)]) des rows approuvées, triées par
    hostname (déterminisme V4). DB absente (premier déploiement) ou table
    absente (pré-migration) → ([], [])."""
    import sqlite3
    if not os.path.exists(db_path):
        return [], []
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True)
    except sqlite3.Error:
        return [], []
    try:
        rows = conn.execute(
            "SELECT hostname, log_user, log_salt, log_pass FROM enrollments "
            "WHERE status='approved' ORDER BY hostname").fetchall()
    except sqlite3.OperationalError:
        rows = []
    finally:
        conn.close()
    approved = [r[0] for r in rows]
    creds = [(r[1], r[2], r[3]) for r in rows if r[1] and r[2] and r[3]]
    return approved, creds


def _read_seed(path: str) -> str:
    try:
        with open(path) as f:
            t = f.read()
    except OSError:
        return ""
    return t if (not t or t.endswith("\n")) else t + "\n"


def _detect_hub_ip() -> str:
    """L'IP du hub sur le réseau local : l'adresse de la ROUTE PAR DÉFAUT (pas
    le bridge docker) — même logique que deploy/hub-deploy.sh.

    Audit (24/11) : parsing par JETON « src » (la valeur qui suit), plus
    robuste que un index dur : l'ancienne version lisait out[6], correct
    uniquement si la route a À LA fois « via <gw> » et « src <ip> » — une
    route directe (sans via) ou sans src cassait l'index (IndexError →
    repli hostname, IP du hub perdue).
    """
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "route", "get", "1"],
            capture_output=True, text=True, check=True).stdout.split()
        if "src" in out:
            i = out.index("src")
            if i + 1 < len(out):
                return out[i + 1]
    except (OSError, subprocess.CalledProcessError):
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "127.0.0.1"


def main(argv=None) -> int:
    """CLI du reconcile (exécuté en root par le systemd oneshot) :
    régénère allowlist.conf + htpasswd_source + l'état dans --dir.
    --sha512crypt PASS SALT : imprime le hash $6$ (outils de génération
    des seeds — pas d'entrée réseau/DB)."""
    import argparse

    p = argparse.ArgumentParser(prog="gateway_reconcile")
    p.add_argument("--dir", default=os.environ.get(
        "VIGICORTEX_GATEWAY_DIR", "/opt/vigicortex/hub/gateway"))
    p.add_argument("--db", default=os.environ.get(
        "VIGICORTEX_DB", "/opt/vigicortex/hub/data/vigicortex.db"))
    p.add_argument("--hub-ip", default=os.environ.get("VIGICORTEX_HUB_IP", "") or None,
                   help="IP du hub (défaut : auto-détectée depuis la route par défaut)")
    p.add_argument("--extra-ip", action="append", default=[],
                   help="IP supplémentaire toujours autorisée (répétable)")
    p.add_argument("--sha512crypt", nargs=2, metavar=("PASS", "SALT"))
    args = p.parse_args(argv)

    if args.sha512crypt:
        print(sha512_crypt(args.sha512crypt[0], args.sha512crypt[1]))
        return 0

    hub_ip = args.hub_ip or _detect_hub_ip()
    # Décision du WRITER (pas du noyau pur, dont la sortie est « exactement »
    # approuvées + hub) : loopback (smokes du hub) + passerelles docker — le
    # flux hôte → port publié arrive dans la gateway avec l'IP passerelle du
    # bridge en source (proxy utilisateur docker, pas 127.0.0.1).
    extra = ["127.0.0.1", *docker_bridge_ips(), *args.extra_ip]
    approved, rows = _read_approved(args.db)
    state = load_state(os.path.join(args.dir, STATE_FILE))
    ips, new_state, warnings = reconcile(
        approved, hub_ip, resolve_hostname, lkg=state, extra_ips=extra,
        hub_hostname=socket.gethostname())
    seed = _read_seed(os.path.join(args.dir, SEED_FILE))
    write_outputs(args.dir, render_allowlist(ips), build_htpasswd(rows, seed),
                  new_state)
    for w in warnings:
        print("reconcile-gateway: %s" % w, file=sys.stderr)
    print("reconcile-gateway: allowlist %d IP(s), %d entrée(s) htpasswd cible — %s"
          % (len(ips), len(rows), args.dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
