# Rapport spike — Trivy SBOM, fidélité du matching vs baseline Vuls (spec 2026-11-19-trivy-spike)

Date : 2026-11-19 — Machine : hub vigicortex (serv-pi-bot-i-01), travail dans scratch
/data/hermes-home/cache/scratch/vc-trivy-spike/ — Repo : /home/hermes/vigicortex (main @ b61fff9)
Méthode : données réelles poussées par les cibles (inventaire dpkg + payload Vuls de 14:24),
SBOM CycloneDX 1.6 générés côté hub, trivy v0.76.2 (sha256 vérifié) en mode offline
(`--skip-db-update --offline-scan`), DB trivy build 2026-11-19T13:02Z. Baseline =
`analysis/analyze.classify_vuln` du repo appliqué au payload Vuls réel.

## VERDICT GLOBAL

**KO en moteur unique pour la partie Debian.** Trois trous bloquants démontrés en condition
réelle : (1) chaîne kernel cassée — l'unique part actionnable des cibles actuelles (1890 CVEs
sur tools) n'est pas détectable par Trivy tel quel ; (2) aucune version de correction dans la
sortie OS (`FixedVersion=null`, statuts affected/fix_deferred/will_not_fix) → le classifieur
maison (vercmp) ne peut pas tourner sur la sortie Trivy seule ; (3) pas de résolution de
version — un paquet déjà au niveau de la version security est signalé `affected` (cas nginx,
§2.3). En parallèle, le spike a révélé un **bug du classifieur maison en production**
(`classify_vuln`, §3) : 183/183 des « faux positifs Trivy » sont en réalité des
mésclassifications de la baseline.

**Recommandation (D25, hors périmètre du spike)** : parser direct du Debian Security
Tracker JSON (86 Mo, source amont de tous les moteurs, kernel inclus via
`repositories.bookworm-security`) pour le Debian multi-releases ; Trivy SBOM comme moteur
Ubuntu au premier target noble (sa DB de 134 Mo compressée couvre toutes les distros) ;
retrait de Vuls une fois le parser Debian en place (−15 Go sur /data).

## 1. Contrat SBOM (§1 spec) — partiellement validé

- `distro_version` respecté : paquet apt 2.6.2 → résultats distincts pour dv=11/12/13
  (mini-SBOM `mini/dv{11,12,13}.cdx.json`).
- Variante binary (nom du binaire installé) : 386 entrées (tools), matching correct
  (binutils, glibc, openssh, vim, nginx…).
- Variante source (nom source dpkg) : 678 entrées — comparable au matching, mais pas au
  1:1 avec la baseline (clé = nom source, pas binaire). C'est la variante binary qui sert
  aux comparaisons ci-dessous.
- Statuts OS v0.76 : `affected` / `fix_deferred` / `will_not_fix`, `FixedVersion=null`
  partout (le statut `fixed` n'apparaît que pour les langages, ex. npm). Le « fixed » d'un
  paquet OS est donc indéterminable sans une source de versions de correction en plus.
- **Kernel cassé.** L'inventaire poussé donne `source=linux-signed-amd64`,
  `srcversion=6.1.190+1` pour linux-image-6.1.0-54-amd64. Zéro matching Trivy dans les deux
  variantes (0 entrée `linux*` sur tools comme diggy). Mini-SBOM : seul le nom littéral
  `linux` matche — avec 10 912 CVEs pour n'importe quelle version (`mini/k1.cdx.json`,
  dv=12) : dataset kernel non filtré par release, sans version de correction. Le lien
  `linux-image-<x>-amd64 → source linux@<version amont>` (6.1.190) n'est résolu ni par
  Trivy, ni par notre collect. Le tracker Debian porte ces données
  (20 850 CVEs `linux`, dont 741 bookworm avec fix dans `repositories.bookworm-security`).
- Conséquence : recall kernel = 0 % ; or les 1890 update-available de tools sont 100 %
  kernel (linux-image-6.1.0-54-amd64, installé 6.1.190-1, security 6.1.192-2).

## 2. Comparaison vs baseline Vuls (variante binary, clé binaire identique)

### 2.1 Table

| cible (release)   | trivy | baseline ua | tp | fp  | dont bug-baseline | only |
|-------------------|------:|------------:|---:|----:|------------------:|-----:|
| serv-ics-tools (bookworm)  | 386 | 1890 | 192 | 183 | 183 | 11 |
| serv-pi-diggy (trixie)     | 265 |    0 | 263 |   0 |   0 |  2 |

tp = (pkg,cve) présent dans un bucket de la baseline (ua/unfixable/unfixed/wont-fix/
removed) ; fp = trivy le signale, baseline « fixed » ; only = trivy le signale, absent de
la baseline. (La baseline Vuls ne liste que les CVEs non fixées sur la cible — c'est la
bonne sémantique : un CVE patché ne doit pas apparaître.)

### 2.2 Les 183 fp tools : 100 % bug de la baseline, 0 faux positif Trivy vrai

Pattern common : fixedState Vuls `upstream fixed version: "U", bookworm(-security) version:
"B"` — c'est le statut tracker **open** (CVE non corrigé sur bookworm, correction
amont seulement). Le classifieur maison lit « bookworm version: B » comme version de
correction et conclut « fixed » quand installé ≥ B. En réalité le paquet reste vulnérable
sur la release :

- 151 cas upstream-only (ex. binutils 2.40-2, CVE-2024-53589 : tracker open, fix amont
  2.44-1 = trixie ; Trivy `affected` = correct) ;
- 32 cas containerd (archive 1.6.20~ds1-1+deb12u3 > security +deb12u2, tracker open,
  urgency non assignée, installé = u3 → vulnérable ; Trivy `affected` = correct).

### 2.3 Les 11 only tools : faux positifs Trivy (absence de résolution de version)

nginx CVE-2026-113425/118899/120967/121810/123007/123633 + 5 autres : tracker open,
fix bookworm-security = 1.22.1-9+deb12u10 ; **nginx installé = 1.22.1-9+deb12u10** (la
version de correction). Trivy signale quand même `affected` → il compare « le paquet
existe sur la release + le CVE est déclaré », sans vercmp(installé, fix). Vuls, lui, ne
les liste pas (paquet patché) — Vuls a raison ici. Le risque est systémique pour tout
paquet au niveau security.

### 2.4 Diggy (trixie, fully patched)

0 fp / 2 only / 263 tp : quand la cible est patchée, le bruit est quasi nul. Les faux
positifs Trivy se concentrent sur les cas « résolu » — exactement ceux que Vuls ne
rapporte pas, donc invisibles sans une baseline de référence.

## 3. Trouvaison maison — bug de `classify_vuln` (production)

`hub/analysis/analyze.py` L56-57, 153-158 : `_BS_RE`/`_BR_RE` capturent
`bookworm-security version: "X"` / `bookworm version: "X"` du fixedState Vuls et
traitent X comme version de correction. Or dans le pattern
`upstream fixed version: "U", bookworm version: "B"`, B est la version présente dans
l'archive, pas une version de correction (le tracker est en statut open). Résultat :
`update-available` si inst < B, sinon **« fixed » alors que le paquet reste vulnérable
sur la release** (bucket correct : `unfixable-release`).

- Impact observé : tools 1198 entrées « fixed » de ce pattern + 32 cas containerd
  (total 183, = 100 % des fp du §2.2). Diggy : 0 entrée du pattern (trixie, fixedStates
  différents — le classifieur est codé bookworm-only, à réviser avec D25).
- Impact exploitation : les deux buckets sont non-actionnables → aucun faux alerte, mais
  le dashboard ment sur l'état « fixed » (faux réconfort : apparmor, binutils…).
- Fix minimal (séparable, à faire maintenant) : dans `classify_vuln`, si `fs`
  startswith `upstream fixed` et qu'aucun marqueur de correction release
  (`bookworm(-security) fixed version`) ne matche → `unfixable-release`, sans passer par
  `_BR_RE`. Le fix structurel (parser tracker) arrive avec D25.

## 4. Opérationnel (§4 spec)

- DB trivy : **134 Mo compressés** (manifeste OCI ghcr aquasecurity/trivy-db, tag schema
  v2), 1,78 Go extraite (mesuré `db-cache/db/trivy.db`). Cycle de build 6 h ;
  `metadata.json` porte `DownloadedAt`/`UpdatedAt` → veille de fraîcheur par mtime
  opérationnelle (pattern déjà en place pour Vuls).
- Volume download : Vuls = 15 Go par download, ~70 downloads/jour (≈1 To/jour, cause de la
  saturation /data). Trivy = 134 Mo par update : 4 updates/jour ≈ 536 Mo/jour ≈ 16 Go/mois,
  ou 1 update/jour (suffisant vu le cycle d'alerte) ≈ 4 Go/mois. Division par ~40 à
  ~250 de la charge réseau selon cadence.
- Scan : 23,8 s au premier scan (inclut le download) ; scans SBOM hors-ligne quelques
  dizaines de secondes par cible (SBOM tools 386 paquets).
- Air-gap : `--download-db-only` + `--skip-db-update`/`--offline-scan` → le scan ne
  déclenchera jamais un download (défaut Vuls corrigé). Fallback multi-registres
  `--db-repository` en cas de panne ghcr.
- Coût disque : 1,78 Go (cache trivy) contre 15 Go (vuls.db) → /data 89 % → ~63 % après
  retrait Vuls.

## 5. Ubuntu (§3 spec) — non testable à ce stade

Aucune cible Ubuntu en prod. Les limites structurelles du §1 (pas de FixedVersion OS,
pas de résolution de version) s'appliquent au moteur, donc probablement à la partie
Ubuntu de la DB. Plan au premier target noble : spike de contrôle identique
(baseline de référence à construire ex nihilo → croiser avec l'API Canonical
`ubuntu.com/security/api/cves.json`), Trivy comme premier moteur, API Canonical comme
source de versions de correction si nécessaire.

## 6. Suivi (décisions proposées, hors périmètre du spike)

1. **D25** : spec parser Debian Security Tracker (86 Mo) — source unique Debian
   multi-releases, kernel inclus (mapping `linux-signed-* → linux@<amont>`),
   classification par `status` + `fixed_version` + `repositories.*-security` (plus de
   fixedState Vuls à parser). Trivy SBOM conservé comme moteur Ubuntu futur.
2. Fix minimal `classify_vuln` (§3) — séparable, production bookworm, à faire avant.
3. Retrait Vuls (−15 Go, config SkipUpdate actuelle retirée) une fois (1) en place.
4. Spike Ubuntu au premier target noble (§5).

Artéfacts (jetables, scratch) : `gen_sbom.py`, `baseline.py`, `compare.py`,
`data/` (payloads réels des 2 cibles), `sbom/`, `results/`, `mini/` (expériences
dv11/12/13, k1-k3, apt, containerd), `tracker.json` (86 Mo, source amont).
