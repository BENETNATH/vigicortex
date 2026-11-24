"""Tests de gateway_reconcile.py — spec 2026-11-23 gateway-log-hardening.

Couvres :
- V2 : sha512_crypt ($6$, 5000 rounds) en pure stdlib — conformité prouvée
  par oracles indépendants : (a) vecteurs connus (suite de test glibc,
  sha512c-test.c), (b) cross-check `openssl passwd -6 -salt <salt> <pass>`
  (binaire système, implémentation indépendante — sortie byte-identique,
  y compris pass > 64 octets) ;
- V1 : noyau reconcile pur — allowlist exacte (approuvées + hub + deny all),
  last-known-good sur échec de résolution, omission + avertissement si
  jamais d'IP connue, cible révoquée absente au run suivant ;
- V4 : idempotence (deux runs mêmes inputs → fichiers byte-identiques) ;
  le pass en clair n'est JAMAIS dans le htpasswd ($6$ uniquement).
"""
import json
import os
import secrets
import sqlite3
import subprocess

import gateway_reconcile as gr


# ---------------------------------------------------------------- V2 oracles --
# (a) Vecteurs connus — suite de tests glibc (crypt/sha512c-test.c, glibc 2.31)
#     : l'implémentation de référence elle-même. Le sel est donné SANS le
#     préfixe $6$ (l'API du module prend le sel nu).
GLIBC_VECTORS = [
    ("Hello world!", "saltstring", 5000,
     "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJu"
     "esI68u4OTLiBFdcbYEdFCoEOfaS35inz1"),
    ("This is just a test", "toolongsaltstrin", 5000,
     "$6$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7o"
     "GDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"),
    ("a very much longer text to encrypt.  This one even stretches over more"
     "than one line.",
     "anotherlongsalts", 1400,
     "$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wP"
     "vMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1"),
    ("we have a short salt string but not a short password", "short", 77777,
     "$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0g"
     "ge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0"),
    # pass vide — vecteur vérifié contre le crypt(3) système (glibc)
    ("", "empty-salt-xx", 5000,
     "$6$empty-salt-xx$qEsxvqEc7xJPTXECyirirBQVNLMIXP6kd2iGZwyFor5i/Tu30L72F6yFiCBgGsQTWQR0uKjvFnaGp55UfoCes."),
]


def test_sha512_crypt_known_vectors():
    for pw, salt, rounds, expected in GLIBC_VECTORS:
        got = gr.sha512_crypt(pw, salt, rounds)
        assert got == expected, \
            "sha512_crypt(%r, %r, %d) != vecteur glibc\n  got: %s\n  exp: %s" \
            % (pw[:24], salt, rounds, got, expected)


def _openssl_6(password, salt):
    r = subprocess.run(
        ["openssl", "passwd", "-6", "-salt", salt, "--", password],
        capture_output=True, text=True, check=True,
    )
    return r.stdout.strip()


def test_sha512_crypt_openssl_crosscheck():
    # (b) Cross-check contre openssl passwd -6 (implémentation indépendante)
    # — byte-identique attendu sur plusieurs couples, dont pass > 64 octets
    # et pass non-ASCII (UTF-8, > 64 octets en mémoire).
    openssl = subprocess.run(["openssl", "version"], capture_output=True)
    if openssl.returncode != 0:
        raise AssertionError("openssl indisponible sur cet hôte (oracle requis)")
    pairs = [
        ("short-pass", "abc123xyz9"),
        ("p" * 100, "salt-65-plus"),      # pass > 64 octets
        ("a" * 200, "A" * 16),            # pass > 64 octets
        ("ünïcødé-üñíçødé" * 5, "s4lt-nonascii0"),  # pass non-ASCII, > 64 octets UTF-8
    ]
    # (le pass VIDE est vérifié par un vecteur connu ci-dessous : openssl
    #  passwd le refuse — il imprime <NULL> au lieu de hacher)
    pairs.append(("".join(secrets.choice("azAZ09-_!@#%&") for _ in range(137)),
                  "".join(secrets.choice("./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
                           for _ in range(16))))
    for pw, salt in pairs:
        assert gr.sha512_crypt(pw, salt) == _openssl_6(pw, salt), \
            "désaccord avec openssl pour pass de %d octets / salt %r" % (len(pw), salt)


def test_sha512_crypt_salt_truncated_to_16_chars():
    # Le sel est borné à 16 caractères (standard crypt $6$) : un sel plus
    # long doit donner le même résultat que ses 16 premiers caractères.
    assert gr.sha512_crypt("pass", "x" * 30) == gr.sha512_crypt("pass", "x" * 16)
    out = gr.sha512_crypt("pass", "y" * 30)
    assert out.startswith("$6$yyyyyyyyyyyyyyyy$"), out


# ------------------------------------------------------- V1 noyau reconcile --
def _fixed_resolve(mapping, fail=()):
    def resolve(host):
        if host in fail:
            raise OSError("résolution impossible (test)")
        if host in mapping:
            return mapping[host]
        raise OSError("inconnu (test)")
    return resolve


def test_reconcile_allowlist_exact():
    # approuvées {A,B} + hub, résolution A→ip_a, B→ip_b :
    # allowlist = exactement allow ip_a; allow ip_b; allow <hub>; deny all;
    ips, lkg, warnings = gr.reconcile(
        ["a-host", "b-host"], "192.168.122.224",
        _fixed_resolve({"a-host": "10.0.0.1", "b-host": "10.0.0.2"}),
    )
    assert ips == ["10.0.0.1", "10.0.0.2", "192.168.122.224"]
    assert gr.render_allowlist(ips) == (
        "allow 10.0.0.1;\nallow 10.0.0.2;\nallow 192.168.122.224;\ndeny all;\n"
    )
    assert lkg == {"a-host": "10.0.0.1", "b-host": "10.0.0.2"}
    assert warnings == []


def test_reconcile_lkg_kept_on_resolution_failure():
    # Résolution de B en échec → last-known-good ip_b_prev conservé
    # (pas de drop sur coupure transitoire) + avertissement (pas de drop
    # silencieux).
    ips, lkg, warnings = gr.reconcile(
        ["a-host", "b-host"], "192.168.122.224",
        _fixed_resolve({"a-host": "10.0.0.1"}, fail=("b-host",)),
        lkg={"b-host": "10.0.9.9"},
    )
    assert ips == ["10.0.0.1", "10.0.9.9", "192.168.122.224"]
    assert lkg == {"a-host": "10.0.0.1", "b-host": "10.0.9.9"}
    assert len(warnings) == 1 and "b-host" in warnings[0] and "10.0.9.9" in warnings[0]


def test_reconcile_never_known_omitted_with_warning():
    # Jamais d'IP connue (échec + pas de LKG) → omise de l'allowlist +
    # avertissement explicite.
    ips, lkg, warnings = gr.reconcile(
        ["a-host", "b-host"], "192.168.122.224",
        _fixed_resolve({"a-host": "10.0.0.1"}, fail=("b-host",)),
    )
    assert ips == ["10.0.0.1", "192.168.122.224"]
    assert lkg == {"a-host": "10.0.0.1"}
    assert len(warnings) == 1 and "b-host" in warnings[0]
    assert "10.0.0.2" not in " ".join(warnings)  # rien d'inventé


def test_resolve_hostname_dns_ip_returned(monkeypatch):
    monkeypatch.setattr("socket.gethostbyname", lambda name: "192.168.122.240")
    assert gr.resolve_hostname("serv-ics-tools-p-01") == "192.168.122.240"


def test_resolve_hostname_loopback_is_resolution_failure(monkeypatch):
    """D-S4 : /etc/hosts (cloud-init) mappe le propre nom de l'hôte vers
    127.0.1.1 ; nsswitch (files d'abord) sert cette entrée avant le DNS
    labo. Le loopback n'est jamais l'IP d'une cible → échec de résolution."""
    monkeypatch.setattr("socket.gethostbyname", lambda name: "127.0.1.1")
    try:
        gr.resolve_hostname("serv-pi-bot-i-01")
    except OSError as e:
        assert "loopback" in str(e)
    else:
        raise AssertionError("résolution loopback acceptée — doit lever OSError")


def test_current_ip_loopback_falls_back_to_lkg(monkeypatch, tmp_path):
    """Le gate (current_ip) ne doit pas comparer l'IP réelle de la cible à
    127.0.1.1 : résolution loopback → repli last-known-good, pas fail-closed
    sur un artefact /etc/hosts."""
    state = tmp_path / ".reconcile-state.json"
    state.write_text('{"serv-pi-bot-i-01": "192.168.122.224"}\n')
    monkeypatch.setattr("socket.gethostbyname", lambda name: "127.0.1.1")
    assert gr.current_ip("serv-pi-bot-i-01",
                        lkg_path=str(state)) == "192.168.122.224"


def test_reconcile_dedup_and_hub_ip():
    # Deux cibles sur la même IP → une seule ligne ; IP du hub = IP d'une
    # cible → une seule ligne.
    ips, _, _ = gr.reconcile(
        ["a-host", "b-host"], "10.0.0.1",
        _fixed_resolve({"a-host": "10.0.0.1", "b-host": "10.0.0.1"}),
    )
    assert ips == ["10.0.0.1"]


def test_reconcile_revoked_target_dropped():
    # B n'est plus approuvée (révoquée) → absente de l'allowlist ET de
    # l'état LKG au run suivant.
    ips, lkg, _ = gr.reconcile(
        ["a-host"], "192.168.122.224",
        _fixed_resolve({"a-host": "10.0.0.1"}),
        lkg={"a-host": "10.0.0.1", "b-host": "10.0.2.2"},
    )
    assert ips == ["10.0.0.1", "192.168.122.224"]
    assert lkg == {"a-host": "10.0.0.1"}


def test_reconcile_hub_hostname_in_state_when_resolution_fails():
    # Hub-as-target (D-S4, audit) : le hub est approuvé ET son autorésolution
    # échoue (loopback) avec un état vide → sans hub_hostname il serait omis
    # de l'état → gate IP 403 permanent. Avec : inscrit à son IP réelle.
    ips, lkg, warnings = gr.reconcile(
        ["a-host", "hub-host"], "192.168.122.224",
        _fixed_resolve({"a-host": "10.0.0.1"}, fail=("hub-host",)),
        hub_hostname="hub-host",
    )
    assert ips == ["10.0.0.1", "192.168.122.224"]
    assert lkg == {"a-host": "10.0.0.1", "hub-host": "192.168.122.224"}
    assert any("hub-host" in w for w in warnings)


def test_reconcile_hub_hostname_pinned_to_hub_ip():
    # L'entrée du hub dans l'état est toujours son IP réelle (hub_ip) —
    # jamais l'issue d'une résolution qui pourrait diverger (split-DNS).
    ips, lkg, _ = gr.reconcile(
        ["hub-host"], "192.168.122.224",
        _fixed_resolve({"hub-host": "10.0.0.99"}),
        hub_hostname="hub-host",
    )
    assert ips == ["10.0.0.99", "192.168.122.224"]
    assert lkg["hub-host"] == "192.168.122.224"


# ------------------------------------------------- V2 htpasswd + V4 idempotence
def test_htpasswd_one_entry_per_target_sha512():
    rows = [
        ("vc-a-host", "saltyabcdef0", "pass-a-1234567890"),
        ("vc-b-host", "zzzz9999zzzz9999", "b" * 80),  # pass > 64 octets
    ]
    seed = "vuls:$6$seedseedseedse$deadbeefdeadbeef\n"
    text = gr.build_htpasswd(rows, seed_lines=seed)
    lines = text.splitlines()
    assert lines[0] == seed.rstrip("\n")          # seed intact, en tête
    target_lines = [l for l in lines if l.startswith("vc-")]
    assert len(target_lines) == 2, "une entrée par cible approuvée"
    for line, (user, salt, pw) in zip(target_lines, rows):
        uname, h = line.split(":", 1)
        assert uname == user
        assert h.startswith("$6$%s$" % salt)      # $6$, 5000 rounds, pas d'apr1
        assert h == gr.sha512_crypt(pw, salt)
    # conformité de l'entrée construite (oracle openssl, pass > 64 octets)
    assert "vc-b-host:" + _openssl_6("b" * 80, "zzzz9999zzzz9999") in lines


def test_htpasswd_never_contains_plaintext_pass():
    # V4 : le pass log en clair n'est JAMAIS dans le htpasswd.
    pw = "plain-secret-9f8e7d6c"
    text = gr.build_htpasswd([("vc-a", "abcdef01234567", pw)])
    assert pw not in text
    assert "vuls" not in text  # sans seed, aucune entrée partagée


def test_reconcile_outputs_byte_identical(tmp_path):
    # V4 : deux runs consécutifs (mêmes inputs) → fichiers byte-identiques.
    resolve = _fixed_resolve({"a-host": "10.0.0.1", "b-host": "10.0.0.2"})

    def run(d):
        state_in = gr.load_state(os.path.join(d, gr.STATE_FILE))
        ips, new_state, _ = gr.reconcile(
            ["a-host", "b-host"], "192.168.122.224", resolve, lkg=state_in)
        gr.write_outputs(
            d, gr.render_allowlist(ips),
            gr.build_htpasswd(
                [("vc-a-host", "salt-a-host-a1", "pw-a"),
                 ("vc-b-host", "salt-b-host-b2", "pw-b")],
                seed_lines="vuls:$6$seedseedseedse$hash\n"),
            new_state,
        )

    d1, d2 = tmp_path / "g1", tmp_path / "g2"
    run(d1); run(d2)
    for name in ("allowlist.conf", "htpasswd_source", gr.STATE_FILE):
        b1 = (d1 / name).read_bytes()
        b2 = (d2 / name).read_bytes()
        assert b1 == b2, "V4 : %s diffère entre deux runs" % name
    # et un second run DANS le même dossier (état persistant lu) : idem
    run(d1)
    assert (d1 / "allowlist.conf").read_bytes() == (d2 / "allowlist.conf").read_bytes()
    assert json.loads((d1 / gr.STATE_FILE).read_text()) == \
        {"a-host": "10.0.0.1", "b-host": "10.0.0.2"}


# ------------------------------- passerelles docker (décision du writer) -----
# Le flux HÔTE → port publié passe par le proxy utilisateur de docker : il
# arrive dans le conteneur gateway avec pour source l'IP Passerelle du bridge
# (172.x.x.1) — pas 127.0.0.1. Les smokes du hub (curl 127.0.0.1:8792) et les
# cibles qui poussent depuis le hub doivent donc être dans l'allowlist.


def _fake_run(mapping, default=(1, "")):
    """subprocess.run factice : (returncode, stdout) par cmd (tuple), sinon default."""
    def run(cmd, **_kw):
        rc, out = mapping.get(tuple(cmd), default)
        return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr="")
    return run


def test_docker_bridge_ips_from_docker_network_ls():
    # Tous les réseaux bridge (docker0 + réseaux des projets compose) :
    # l'IP passerelle côté hôte de chacun.
    run = _fake_run({
        ("docker", "network", "ls", "--filter", "driver=bridge",
         "--format", "{{.Name}}"): (0, "docker0\nvigicortex-hub_default\n"),
        ("docker", "network", "inspect", "docker0", "--format",
         "{{(index .IPAM.Config 0).Gateway}}"): (0, "172.17.0.1\n"),
        ("docker", "network", "inspect", "vigicortex-hub_default", "--format",
         "{{(index .IPAM.Config 0).Gateway}}"): (0, "172.19.0.1\n"),
    })
    assert gr.docker_bridge_ips(run=run) == ["172.17.0.1", "172.19.0.1"]


def test_docker_bridge_ips_fallback_ip_docker0():
    # docker indisponible (permission denied / démon arrêté) → repli sur
    # l'interface docker0 (iproute2).
    run = _fake_run({
        ("ip", "-4", "-o", "addr", "show", "docker0"):
            (0, "2: docker0    inet 172.17.0.1/16 brd 172.17.255.255 "
                "scope global docker0\n"
                "    valid_lft forever preferred_lft forever\n"),
    })
    assert gr.docker_bridge_ips(run=run) == ["172.17.0.1"]


def test_docker_bridge_ips_empty_when_unavailable():
    # ni docker, ni docker0 → [] (un hub sans docker n'a pas de gateway docker).
    assert gr.docker_bridge_ips(run=_fake_run({})) == []


def test_cli_allowlist_includes_docker_bridge_ips(tmp_path, monkeypatch):
    # Décision du WRITER (pas du noyau pur, dont la sortie est « exactement »
    # approuvées + hub) : loopback + passerelles docker toujours allowlistées.
    gw = tmp_path / "gateway"
    monkeypatch.setattr(gr, "resolve_hostname", _fixed_resolve({}))
    monkeypatch.setattr(gr, "docker_bridge_ips", lambda: ["172.19.0.1"])
    rc = gr.main(["--dir", str(gw), "--db", str(tmp_path / "nope.db"),
                  "--hub-ip", "10.1.1.1"])
    assert rc == 0
    assert (gw / "allowlist.conf").read_text() == \
        "allow 10.1.1.1;\nallow 127.0.0.1;\nallow 172.19.0.1;\ndeny all;\n"


# ------------------------------------------------------------------- CLI -----
def _make_db(path, rows):
    conn = sqlite3.connect(path)
    conn.execute(
        """CREATE TABLE enrollments (
            id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip TEXT,
            os_info TEXT, services TEXT, containers TEXT, logs TEXT,
            propose TEXT, status TEXT NOT NULL DEFAULT 'pending',
            token TEXT UNIQUE, created_at TEXT NOT NULL, decided_at TEXT,
            log_user TEXT, log_pass TEXT, log_salt TEXT)""")
    for r in rows:
        conn.execute(
            "INSERT INTO enrollments (id, hostname, status, log_user, log_pass,"
            " log_salt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", r)
    conn.commit()
    conn.close()


def test_cli_end_to_end(tmp_path, monkeypatch):
    gw = tmp_path / "gateway"
    db = tmp_path / "hub.db"
    _make_db(db, [
        ("id1", "a-host", "approved", "vc-a-host", "pw-a", "salt-a-host-a1", "2026-11-23T00:00:00"),
        ("id2", "b-host", "approved", "vc-b-host", "pw-b", "salt-b-host-b2", "2026-11-23T00:00:00"),
        ("id3", "c-host", "pending", None, None, None, "2026-11-23T01:00:00"),
        ("id4", "d-host", "revoked", "vc-d-host", "pw-d", "salt-d-host-d3", "2026-11-23T02:00:00"),
    ])
    gw.mkdir()
    (gw / "htpasswd.bootstrap").write_text("vuls:$6$seedseedseedse$hash\n")
    monkeypatch.setattr(gr, "resolve_hostname",
                        _fixed_resolve({"a-host": "10.0.0.1", "b-host": "10.0.0.2"}))
    # hermétique : la détection des passerelles docker est couverte à part
    # (test_cli_allowlist_includes_docker_bridge_ips).
    monkeypatch.setattr(gr, "docker_bridge_ips", lambda: [])
    # hermétique : le hostname du hub (hub-as-target) est piqué à son IP
    # réelle dans l'état — pas le nom machine du poste de test.
    monkeypatch.setattr(gr.socket, "gethostname", lambda: "hub-host")

    rc = gr.main(["--dir", str(gw), "--db", str(db), "--hub-ip", "192.168.122.224"])
    assert rc == 0

    allow = (gw / "allowlist.conf").read_text()
    assert allow == ("allow 10.0.0.1;\nallow 10.0.0.2;\nallow 127.0.0.1;\n"
                     "allow 192.168.122.224;\ndeny all;\n")
    htp = (gw / "htpasswd_source").read_text()
    lines = htp.splitlines()
    assert lines[0] == "vuls:$6$seedseedseedse$hash"
    assert "vc-a-host:$6$salt-a-host-a1$" in htp
    assert "vc-b-host:$6$salt-b-host-b2$" in htp
    assert "vc-d-host" not in htp          # révoquée : aucune entrée
    assert "c-host" not in htp             # pending : aucune entrée
    assert ("pw-a" not in htp) and ("pw-b" not in htp)   # V4 : jamais le pass clair
    state = json.loads((gw / gr.STATE_FILE).read_text())
    # hub-as-target (D-S4) : le hub est inscrit dans l'état à son IP réelle
    # même si son autorésolution échoue (loopback) — gate IP 403 évité.
    assert state == {"a-host": "10.0.0.1", "b-host": "10.0.0.2",
                     "hub-host": "192.168.122.224"}


def test_cli_missing_db_is_empty_allowlist(tmp_path, monkeypatch):
    # Premier déploiement : DB absente → allowlist = hub + loopback seulement.
    gw = tmp_path / "gateway"
    monkeypatch.setattr(gr, "resolve_hostname", _fixed_resolve({}))
    monkeypatch.setattr(gr, "docker_bridge_ips", lambda: [])
    rc = gr.main(["--dir", str(gw), "--db", str(tmp_path / "nope.db"),
                 "--hub-ip", "10.1.1.1"])
    assert rc == 0
    assert (gw / "allowlist.conf").read_text() == \
        "allow 10.1.1.1;\nallow 127.0.0.1;\ndeny all;\n"
    assert (gw / "htpasswd_source").read_text() == ""


def test_cli_sha512crypt_prints_hash(capsys):
    assert gr.main(["--sha512crypt", "mypassword", "saltyvalue"]) == 0
    out = capsys.readouterr().out.strip()
    assert out.startswith("$6$saltyvalue$")
    assert out == _openssl_6("mypassword", "saltyvalue")


def test_detect_hub_ip_src_token_variants(monkeypatch):
    """Audit (24/11) : l'IP vient du jeton « src » — robuste à la présence
    ou non de « via <gw> » (l'ancienne version lisait out[6] en dur : une
    route directe sans via, ou sans src, cassait l'index)."""
    def _fake_run(out_str):
        class R:
            stdout = out_str
        def run(cmd, **kw):
            return R()
        monkeypatch.setattr(gr.subprocess, "run", run)

    # cas normal : via + src
    _fake_run("default via 192.168.122.1 dev eth0 src 192.168.122.224 uid 0\n    cache\n")
    assert gr._detect_hub_ip() == "192.168.122.224"
    # route directe : sans « via », « src » plus tôt
    _fake_run("1 dev eth0 src 192.168.122.224 uid 0\n    cache\n")
    assert gr._detect_hub_ip() == "192.168.122.224"
    # pas de « src » du tout → repli hostname (jamais d'IndexError)
    _fake_run("default via 192.168.122.1 dev eth0 uid 0\n")
    monkeypatch.setattr(gr.socket, "gethostbyname", lambda h: "10.0.0.9")
    monkeypatch.setattr(gr.socket, "gethostname", lambda: "hub")
    assert gr._detect_hub_ip() == "10.0.0.9"
