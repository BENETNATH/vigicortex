#!/usr/bin/env python3
"""VigiCortex hub — dashboard read-only (HTML).

Lit les mêmes sources que monitor.sh (data/ : snapshots des cibles,
analyse du hub, alertes pending, pushs horodatés) et génère une page
HTML unique auto-contenue : JSON embarqué, JS natif, zéro ressource
externe (pas de CDN — fonctionne hors ligne).

La page ne contient AUCUN identifiant : l'accès est protégé par les
deux couches de la gateway nginx (allowlist IP + basic auth par cible,
mêmes fichiers que /loki/) — https://hub:8792/dashboard.

Lecture seule : ne modifie pas le data-dir, ne stage ni n'envoie rien.

Usage :
  dashboard.py --data-dir /opt/vigicortex/hub/data
               [--out /opt/vigicortex/hub/gateway/dashboard.html]
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in ("report", "digest", "alert"):
    sys.path.insert(0, os.path.join(_HERE, _p))

_STALE_MIN = 90  # même seuil que monitor.sh (collect ~15 min/cycle)


def build_payload(data_dir: str) -> dict:
    """Récap structuré (mêmes règles de risque que actor.py).

    Jamais fatal : source absente → payload vide (la page reste valide,
    « Aucune cible »). Les télémetries ne doivent pas casser le dashboard.
    """
    import actor
    import digest
    import gate

    hosts: dict = {}
    try:
        hosts = digest.attach_capacity(
            digest.inject_hub(digest.build_report(data_dir)), data_dir
        ).get("hosts", {}) or {}
    except Exception:
        hosts = {}

    risks = {n: actor._host_risk(h) for n, h in hosts.items()}
    payload = {
        "generated_at": datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC"),
        "total": len(hosts),
        "ok": sorted(n for n, r in risks.items() if r == "ok"),
        "hosts": [
            {
                "name": n,
                "os": (hosts[n].get("os") or {}).get("name", ""),
                "risk": risks[n],
                "tasks": [ln.strip() for ln in actor._host_finding_lines(n, hosts[n])],
            }
            for n in sorted(hosts)
            if risks[n] != "ok"
        ],
        "system": {"bits": [], "pending": None, "pushes": {}, "stale": []},
    }

    # Briques du hub (analyse 15 min) — les ok SONT montrés (tableau de bord).
    s = payload["system"]
    try:
        with open(os.path.join(data_dir, "analysis", "latest.json")) as f:
            analysis = json.load(f)
        hub = analysis.get("hub") or {}
        svcs = hub.get("services") or {}
        s["bits"] = [
            f"{k} {'ok' if svcs.get(k) == 'ok' else svcs.get(k, '?')}"
            for k in ("loki", "enrollment", "gateway", "vulns_data")
            if k in svcs
        ]
        ages = hub.get("vulns_data_ages") or {}
        if ages:
            s["bits"].append(f"CVE {max(ages.values()):.0f} h")
        gen = analysis.get("generated_at")
        if gen:
            try:
                age = datetime.now(timezone.utc) - datetime.fromisoformat(gen)
                s["bits"].append(f"analyse {int(age.total_seconds() // 60)} min")
            except ValueError:
                pass
    except Exception:
        s["bits"] = []

    # Alertes en attente de livraison (SMTP/ntfy/Matrix down, ou SLA en cours).
    try:
        pend = gate.list_pending(data_dir)
        if pend:
            kinds: dict[str, int] = {}
            for it in pend:
                k = it.get("kind", "?")
                kinds[k] = kinds.get(k, 0) + 1
            s["pending"] = f"{len(pend)} pending (" + ", ".join(
                f"{n} {k}" for k, n in sorted(kinds.items())) + ")"
    except Exception:
        pass

    # Fraîcheur des cibles : dernier push RÉEL par cible (fichier horodaté
    # <type>-<ts>Z.json — le signal vrai, pas le mtime des snapshots).
    now = datetime.now(timezone.utc)
    last: dict[str, datetime] = {}
    if os.path.isdir(data_dir):
        for host in sorted(os.listdir(data_dir)):
            hd = os.path.join(data_dir, host)
            if not os.path.isdir(hd) or host.startswith("_"):
                continue
            best = ""
            for name in os.listdir(hd):
                m = re.match(r"^[A-Za-z0-9._-]+-(\d{8}T\d{6})Z\.json$", name)
                if m and m.group(1) > best:
                    best = m.group(1)
            if best:
                last[host] = datetime.strptime(best, "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc)
    for hst in sorted(last):
        mins = int((now - last[hst]).total_seconds() // 60)
        s["pushes"][hst] = (f"il y a {mins // 60} h {mins % 60} min" if mins >= 60
                            else f"il y a {mins} min")
    for hst in sorted(hosts):
        if hst not in s["pushes"]:
            s["pushes"][hst] = "jamais vu"
    s["stale"] = sorted(
        h for h, t in last.items() if (now - t).total_seconds() > _STALE_MIN * 60)
    return payload


HTML = r"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="900">
<title>VigiCortex — dashboard</title>
<style>
  :root { --bg:#0f1216; --card:#171c22; --border:#2a323c; --txt:#d7dee6;
          --dim:#8a96a3; --ok:#57d38c; --high:#ff6b6b; --mid:#ffb454; --low:#74a8ff; }
  * { box-sizing:border-box; }
  body { margin:0; padding:24px; background:var(--bg); color:var(--txt);
         font:14px/1.5 system-ui,-apple-system,sans-serif; }
  header { display:flex; align-items:baseline; gap:14px; margin-bottom:20px; flex-wrap:wrap; }
  h1 { font-size:18px; margin:0; letter-spacing:.5px; }
  h2 { font-size:15px; }
  #gen { color:var(--dim); font-size:12px; }
  .badge { padding:2px 10px; border-radius:999px; font-weight:600; font-size:13px; }
  .b-ok { background:#12351f; color:var(--ok); }
  .b-todo { background:#3a2a12; color:var(--mid); }
  .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); gap:14px; margin-top:14px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }
  .os { color:var(--dim); font-size:12px; margin-bottom:8px; }
  .tag { display:inline-block; padding:1px 8px; border-radius:6px; font-size:11px; font-weight:700; letter-spacing:.4px; }
  .t-HAUT { background:#3a1414; color:var(--high); }
  .t-MOYEN { background:#3a2a12; color:var(--mid); }
  .t-BAS { background:#152639; color:var(--low); }
  ul { margin:6px 0 0; padding-left:18px; }
  li { margin:3px 0; }
  .okline { color:var(--ok); }
  .stale { color:var(--high); }
  #sys { margin-top:16px; }
  .bits span { display:inline-block; margin:3px 10px 3px 0; color:var(--dim); }
  .pending { color:var(--mid); margin-top:8px; }
  footer { margin-top:24px; color:var(--dim); font-size:11px; }
</style>
</head>
<body>
<header>
  <h1>VIGICORTEX</h1>
  <span id="gen"></span><span id="counts" class="badge b-ok"></span>
</header>
<main id="main"></main>
<footer>lecture seule — régénéré toutes les 15 min par le hub (vigicortex-dashboard) · auto-refresh 15 min</footer>
<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById("data").textContent);
const esc = s => String(s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const main = document.getElementById("main");
document.getElementById("gen").textContent = D.generated_at;
const c = document.getElementById("counts");
c.textContent = D.total + " cible" + (D.total > 1 ? "s" : "") + " — " + D.ok.length + " OK / " + D.hosts.length + " à traiter";
c.className = "badge " + (D.hosts.length ? "b-todo" : "b-ok");
let h = "";
if (D.ok.length) h += '<div class="okline">OK : ' + D.ok.map(esc).join(" · ") + "</div>";
if (D.hosts.length) {
  h += '<div class="grid">';
  for (const x of D.hosts) {
    h += '<div class="card"><h2>' + esc(x.name) + ' <span class="tag t-' + x.risk + '">' + x.risk + "</span></h2>"
       + '<div class="os">' + esc(x.os) + "</div><ul>"
       + x.tasks.map(t => "<li>" + esc(t) + "</li>").join("")
       + "</ul></div>";
  }
  h += "</div>";
}
if (!D.total) h += '<div class="os">Aucune cible — données du hub absentes (premier déploiement ?).</div>';
const s = D.system || {};
let sys = '<div class="card" id="sys"><h2>Système (hub)</h2><div class="bits">';
sys += (s.bits && s.bits.length) ? s.bits.map(b => "<span>" + esc(b) + "</span>").join("") : "<span>analyse absente</span>";
for (const [host, ts] of Object.entries(s.pushes || {}))
  sys += '<span class="' + ((s.stale || []).includes(host) ? "stale" : "") + '">' + esc(host) + " : " + esc(ts) + "</span>";
sys += "</div>";
if (s.pending) sys += '<div class="pending">⚠ ' + esc(s.pending) + "</div>";
sys += "</div>";
main.innerHTML = h + sys;
</script>
</body>
</html>
"""


def render(payload: dict) -> str:
    # `</` neutralisé : un nom d'hôte malin ne peut pas refermer le <script>
    # du payload (JSON embarqué = le seul contenu dynamique de la page).
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return HTML.replace("__DATA__", data.replace("</", "<\\/"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Dashboard read-only VigiCortex (HTML statique)")
    ap.add_argument("--data-dir", default="/opt/vigicortex/hub/data")
    ap.add_argument("--out", default=None,
                    help="HTML cible (défaut : <hubdir>/gateway/dashboard.html)")
    a = ap.parse_args(argv)
    out = a.out or os.path.join(_HERE, "gateway", "dashboard.html")
    payload = build_payload(a.data_dir)
    tmp = out + ".tmp"
    with open(tmp, "w") as f:
        f.write(render(payload))
    os.replace(tmp, out)  # atomique : nginx ne sert jamais une page à moitié écrite
    os.chmod(out, 0o644)
    todo = len(payload["hosts"])
    print(f"dashboard : {payload['total']} cibles — "
          f"{payload['total'] - todo} OK / {todo} à traiter → {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
