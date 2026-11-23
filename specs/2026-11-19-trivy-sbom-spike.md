# Spec : Spike Trivy — fidélité du matching SBOM vs baseline Vuls

Date : 2026-11-19 — Statut : exécutée — verdict KO en moteur unique Debian
(rapport : specs/e2e/2026-11-19-trivy-sbom-spike/report.md, commit a6ee0f8)

## Contexte

La DB Vuls (~15 Go nightly) se retélécharge à chaque request de scan tant que le
nightly a plus de 6 h (défaut `vuls2.shouldDownload`, vérifié dans le code source) :
~70 fetchs/jour, /data saturé (89 %), incidents SQLITE_FULL « No reply ». Décision
user : remplacer Vuls par Trivy (`trivy-db` ~50 Mo, tous distros — Debian multi-releases
+ Ubuntu au programme). RISK unique non résolu : le contrat de matching — un SBOM non
généré par Trivy « peut donner une détection inexacte » (doc officielle). Le spike
répond sur données réelles AVANT tout build de production.

Baseline de référence (scan du 2026-11-19 14:24, conteneur vc-vuls) :
- serv-ics-tools-p-01 (Debian bookworm) : 2865 CVEs bruts
- serv-pi-diggy-p-01 (Debian bookworm) : 759 CVEs bruts
- La CLASSEIFICATION (hub/analysis/classify_vuln sur vuls.latest.json) est la
  référence, pas le compteur brut : `update-available` est la seule catégorie
  actionnable.

## Périmètre

- §1 Contrat SBOM : CycloneDX généré de l'inventaire dpkg poussé → `trivy sbom`
  identifie les OS packages avec les bonnes versions corrigées.
- §2 Classification : mapping Trivy JSON → nos catégories, mesuré contre la baseline
  Vuls (recall sur update-available, faux positifs quantifiés).
- §3 Ubuntu : la donnée Ubuntu (noble) renvoie des versions de fix spécifiques
  (roadmap cibles Ubuntu).
- §4 Opérationnel : fetch unique de la DB pinnée, scan offline, fraîcheur surveillable.
- NE COUVRE PAS : l'intégration prod (aucun timer, aucune unité, detect.py et la
  chaîne gate/alertes inchangés), le retrait de Vuls, Grype (revisité seulement si
  §1 échoue), les cibles (aucun changement côté cible), le champ `source` dans le
  collect (le spike le contourné côté hub — voir §2).

## Versions pinnées

- Trivy v0.76.2 (release 2026-11-05, vérifiée via GitHub API le 19/11) — binaire
  linux/amd64, sha256 vérifié au téléchargement.
- `trivy-db` (ghcr.io/aquasecurity/trivy-db, tag 2 = dernier schema) : version du
  fetch notée dans le rapport (metadata.json).

## §1 Contrat SBOM

Donné : `packages.latest.json` d'une cible réelle (nom binaire + version) et la
release (bookworm, connue depuis le payload `os`).
Quand : génération d'un SBOM CycloneDX 1.6 (un component par package) puis
`trivy sbom <fichier> --format json --skip-db-update --offline-scan
--severity UNKNOWN --vuln-severity-source debian`.
Alors :
- P1.1 — Un package vulnérable connu de la baseline (choisi parmi les
  `update-available` du scan Vuls) est détecté par Trivy, avec sa version de fix.
- P1.2 — **Cas source/binaire** (le piège libldb2 documenté) : au moins 3 packages
  binaires dont la CVE est tracée au niveau SOURCE (ex. `zlib1g`→`zlib`,
  `libssl3`→`openssl`, `libldb2`→`ldb`) sont détectés correctement. Si Trivy ne
  résout pas binaire→source seul, la variante « enrichissement source » (mapping
  binaire→source calculé côté hub depuis `dpkg -f` ou une table de correspondance
  statique) est testée en P1.2b et le verdict note laquelle des deux formes
  fonctionne.
- P1.3 — Un package NON vulnérable (à jour) ne produit pas de faux positif ; le
  taux global de faux positifs est mesuré (P2.2).
- P1.4 — Format SBOM : variante (a) purl `pkg:deb/debian/<n>@<v>?arch=amd64&
  distro_version=12` testée en premier ; variante (b) CPE 2.3 si (a) échoue. Le
  rapport note le format retenu.

## §2 Classification

Donné : la sortie JSON Trivy de §1 + la baseline `classify_vuln` sur
`vuls.latest.json` (mêmes hôtes, même jour).
Quand : mapping des status Trivy vers nos catégories :
`fixed`+FixedVersion → `update-available` si inst < fix (vercmp house), `fixed`
si inst ≥ fix ; `will_not_fix` / `end_of_life` → `debian-wont-fix` /
`unfixable-release` ; `under_investigation` / `fix_deferred` → `unfixed`.
Alors :
- P2.1 — RECALL : 100 % des CVEs classés `update-available` par la baseline Vuls
  sont rapportés par Trivy (même CVE, fix comparable au vercmp). Toute absence est
  listée nommément dans le rapport avec une explication.
- P2.2 — PRÉCISION : le nombre de faux positifs (Trivy dit vulnérable, baseline dit
  `fixed`) est quantifié ; seuil de validité : < 5 % des CVEs rapportés, sinon
  PARTIAL avec analyse des causes.
- P2.3 — Les versions de fix renvoyées par Trivy pour `update-available` sont
  cohérentes avec bookworm-security (pas de version de release plus récente —
  piège D24 lineage documenté sur libldb2).

## §3 Ubuntu

Donné : un inventaire noble SYNTHÉTIQUE mais réel — versions exactes de
`openssl`, `openssh-client`, `systemd` telles que publiées dans l'archive noble
(lues depuis packages.ubuntu.com, pas inventées).
Quand : même pipeline, `distro_version=24.04`,
`--vuln-severity-source ubuntu`.
Alors :
- P3.1 — Des CVEs avec versions de fix spécifiques noble (pockets `-0ubuntuX`)
  sont renvoyés, distincts des versions Debian quand elles existent.

## §4 Opérationnel

Donné : Trivy pinné + réseau du hub.
Quand : fetch de la DB (`TRIVY_CACHE_DIR` scratch) puis scans offline.
Alors :
- P4.1 — Taille réelle de la trivy-db mesurée (attendu ~50 Mo) ; fetch unique,
  aucun re-download si `--skip-db-update`.
- P4.2 — La fraîcheur est surveillable : un seul fichier avec mtime fiable
  (le futur veille : mtime > 30 h → alerte).
- P4.3 — Le temps de scan des 2 cibles est mesuré (référence pour le timer).

## Tests / Verdict

- Pas de TDD (spike jetable) ; la preuve = les mesures du rapport.
- Code du spike : scratch (`/data/hermes-home/cache/scratch/vc-trivy-spike/`),
  JAMAIS commité dans le repo — pas de contamination de la suite CI.
- Rapport : `specs/e2e/2026-11-19-trivy-sbom/report.md` (pattern des e2e existants) —
  VALIDATED | PARTIAL | INVALIDATED par section, avec les compteurs, les exemples
  nommés, les temps. Commit dans le repo.
- Décision go/no-go :
  - §1+§2 VALIDATED sur bookworm → spec de remplacement Vuls→Trivy (production).
  - §2 PARTIAL/INVALIDATED → repli option B' : parsers maison sur tracker JSON
    Debian (86 Mo, source commune aux moteurs) + API Canonical pour Ubuntu,
    100 % stdlib Python. Dans les deux cas les 15 Go de vuls.db partent.

## Hors périmètre (noté, non tranché)

- Grype (grype-db 65 Mo, `db check`/age validation) : à comparer seulement si
  Trivy échoue au §1.
- Enrichissement OSV/EPSS : déjà intégré (query.py), complément conservé.
- Retrait du conteneur Vuls + suppression vuls.db (−15 Go) : dans la spec de
  remplacement, APRÈS validation.
- Changement du collect (champ `source` poussé par la cible) : seulement si le
  mapping binaire→source côté hub s'avère insuffisant (§2 P1.2b).
