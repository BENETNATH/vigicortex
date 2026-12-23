"""CVE matching for Debian (Security Tracker) and Ubuntu (OVAL).

Ported from the v1 matcher (validated against dpkg and real tracker data).
Debian data is keyed by SOURCE package, Ubuntu OVAL by BINARY package.
The reliable test is always `vercmp(installed, fix)`; the tracker status only
feeds the dedicated buckets (wontfix / undetermined / removed / unfixed).

Pure stdlib. Data access goes through a tiny `StView` interface so the same
code runs on in-memory fixtures (tests) and on the SQLite feed tables (hub).
"""

from __future__ import annotations

from .versions import _lineage_conflict, vercmp

# Tracker statuses meaning "Debian will not fix this on that release".
_WONTFIX = ("wontfix", "ignored", "postponed")

_UBUNTU_KERNEL_FLAVORS = {
    "armadaxp",
    "mako",
    "manta",
    "flo",
    "goldfish",
    "joule",
    "raspi",
    "raspi2",
    "snapdragon",
    "allwinner",
    "aws",
    "azure",
    "bluefield",
    "dell300x",
    "gcp",
    "gke",
    "gkeop",
    "ibm",
    "iot",
    "laptop",
    "lowlatency",
    "kvm",
    "nvidia",
    "oem",
    "oracle",
    "euclid",
    "hwe",
    "riscv",
    "starfive",
    "realtime",
    "mtk",
}


def _rename_kernel_source(family: str, name: str) -> str:
    """Normalised kernel source name (linux-signed -> linux, strip -amd64 ...)."""
    if not name.startswith("linux-"):
        return name
    if family in ("debian", "raspbian"):
        return (
            name.replace("linux-signed", "linux")
            .replace("linux-latest", "linux")
            .replace("-amd64", "")
            .replace("-arm64", "")
            .replace("-i386", "")
        )
    if family == "ubuntu":
        return name.replace("linux-signed", "linux").replace("linux-meta", "linux")
    return name


def _is_kernel_source(family: str, name: str) -> bool:
    """True if the SOURCE package is a kernel (same rule as Vuls models.IsKernelSourcePackage)."""
    if family not in ("debian", "raspbian", "ubuntu"):
        return False
    ss = _rename_kernel_source(family, name).split("-")
    if len(ss) == 1:
        return ss[0] == "linux"
    if len(ss) >= 2 and ss[0] == "linux":
        if family != "ubuntu" and ss[1] == "grsec":
            return True
        try:
            float(ss[1])
            return True
        except ValueError:
            return family == "ubuntu" and ss[1] in _UBUNTU_KERNEL_FLAVORS
    return False


def _kernel_filter(family: str, kernel: str, packages: dict, src_pkgs: dict) -> None:
    """In place: keep only the binaries of the RUNNING kernel for kernel sources (other kernel
    binaries are dropped from `packages` too, as Vuls does when deriving Packages from SrcPackages)."""
    if not kernel or not src_pkgs:
        return
    for src_name in list(src_pkgs):
        if not _is_kernel_source(family, src_name):
            continue
        keep = {f"linux-image-{kernel}", f"linux-headers-{kernel}"}
        kept = [bn for bn in src_pkgs[src_name]["binaryNames"] if bn in keep]
        for bn in src_pkgs[src_name]["binaryNames"]:
            if bn not in kept:
                packages.pop(bn, None)
        if kept:
            src_pkgs[src_name]["binaryNames"] = kept
        else:
            del src_pkgs[src_name]


# --------------------------------------------------------------- scan model --
def build_scan(family: str, kernel: str, pkgs: list[dict]) -> dict:
    """Inventory rows -> scan dict used by the matchers.

    `pkgs` rows: {name, version, source, srcversion}. `srcPackages` maps the
    SOURCE package to its installed binaries: Debian tracker data is keyed by
    source, so without it detection silently returns nothing.
    """
    packages: dict[str, dict] = {}
    src_pkgs: dict[str, dict] = {}
    for p in pkgs:
        name = p.get("name")
        if not name:
            continue
        packages[name] = {"name": name, "version": p.get("version") or ""}
        src = p.get("source") or ""
        if src:
            entry = src_pkgs.setdefault(
                src,
                {
                    "name": src,
                    "version": p.get("srcversion") or p.get("version") or "",
                    "binaryNames": [],
                },
            )
            if name not in entry["binaryNames"]:
                entry["binaryNames"].append(name)
    _kernel_filter(family, kernel or "", packages, src_pkgs)
    scan = {
        "family": family,
        "packages": packages,
        "runningKernel": {"release": kernel or ""},
    }
    if src_pkgs:
        scan["srcPackages"] = src_pkgs
    return scan


# -------------------------------------------------------------- data views --
class DictSt:
    """In-memory Debian tracker view: {source: {cve: {suite: rec}}}."""

    def __init__(self, st: dict):
        self.st = st

    def cves(self, source: str):
        return self.st.get(source)

    def kernel_sources(self) -> list[str]:
        return [s for s in self.st if s == "linux" or s.startswith("linux-")]


def _sev_from_urgency(urgency) -> str | None:
    """Tracker urgency -> severity. No CVSS in the tracker: the urgency IS
    Debian's judgement. Anything else ("unimportant", "not yet assigned"...)
    maps to None; a severity is never invented."""
    return {"high": "high", "medium": "medium", "low": "low"}.get(urgency)


def _major_minor(ver: str) -> str:
    parts = (ver or "").split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else (ver or "")


def classify_release(
    status, sec, arc, inst, fver, nodsa_reason=None, kernel=False
) -> str:
    """Classify one CVE for one suite.

    Buckets: package-removed, debian-wont-fix, undetermined, unfixable-release,
    unfixed, update-available (actionable with apt), fixed.
    `fver` = the tracker's fixed_version FOR THIS SUITE (a Debian version, "0" = never
    affected); `sec`/`arc` = what repositories.<suite>-security / <suite> ship today.

    The installed version is compared with `fver`, the version that fixed THIS CVE. Comparing
    it with today's repository version instead would mark every CVE ever fixed in the package
    (hundreds for openssl) as soon as the host misses the latest update.
    """
    if status == "removed":
        return "package-removed"
    if status in _WONTFIX or (status or "").startswith("no-dsa"):
        return "debian-wont-fix"
    if status == "undetermined":
        return "undetermined"
    if status == "open" or not fver:
        # no fix released for this suite
        if status != "open":
            return (
                "fixed"  # resolved without a version: nothing to compare, nothing to do
            )
        if kernel:
            return "unfixable-release"
        return (
            "debian-wont-fix" if nodsa_reason in ("postponed", "ignored") else "unfixed"
        )
    if fver == "0" or vercmp(inst, fver) >= 0 or _lineage_conflict(inst, fver):
        return "fixed"  # never affected, or the installed version already has the fix
    if any(v and vercmp(v, fver) >= 0 for v in (sec, arc)):
        return "update-available"  # apt upgrade brings the fix
    return (
        "unfixable-release"  # fixed upstream in Debian, not yet shipped for this suite
    )


def _fix_version(r) -> str:
    """Version apt would install to get the fix: the highest of the two repositories."""
    sec, arc = r.get("sec") or "", r.get("arc") or ""
    if sec and arc:
        return sec if vercmp(sec, arc) >= 0 else arc
    return sec or arc


def _vuln(cid, pkg, inst, r) -> dict:
    return {
        "id": cid,
        "package": pkg,
        "installed": inst,
        "fixed": _fix_version(r),
        "severity": _sev_from_urgency(r.get("urgency")),
    }


def _kernel_vulns(scan: dict, st, suite: str, seen: set) -> list[dict]:
    """CVEs of the RUNNING kernel.

    The tracker keys the kernel under `linux` or `linux-<maj.min>` while the
    installed source is `linux-signed-*` (absent from the tracker), so the
    plain source walk never finds it. Match the running kernel image against
    the series whose fix version has the same major.minor.
    """
    running = (scan.get("runningKernel") or {}).get("release") or ""
    if not running:
        return []
    pkg = f"linux-image-{running}"
    inst = ((scan.get("packages") or {}).get(pkg) or {}).get("version") or ""
    if not inst:
        return []
    mm = _major_minor(inst)
    src = None
    for s in st.kernel_sources():
        cves = st.cves(s)
        if not cves:
            continue
        sample = next(
            (
                per.get(suite, {}).get("sec")
                for per in cves.values()
                if per.get(suite, {}).get("sec")
            ),
            None,
        )
        if sample and _major_minor(sample) == mm:
            src = s
            break
    src = src or "linux"
    cves = st.cves(src)
    if not cves or src in (scan.get("srcPackages") or {}):
        return []
    out: list[dict] = []
    for cid, per in cves.items():
        r = per.get(suite)
        if not r or (cid, pkg) in seen:
            continue
        seen.add((cid, pkg))
        v = _vuln(cid, pkg, inst, r)
        v["classification"] = classify_release(
            r.get("status"),
            r.get("sec"),
            r.get("arc"),
            inst,
            r.get("fver"),
            nodsa_reason=r.get("nodsa_reason"),
            kernel=True,
        )
        out.append(v)
    return out


def match_debian(scan: dict, st, suite: str) -> list[dict]:
    """scan + tracker view -> list of {id, package, installed, fixed,
    severity, classification}. `package` is the SOURCE name."""
    if isinstance(st, dict):
        st = DictSt(st)
    vulns: list[dict] = []
    seen: set = set()
    for src, entry in (scan.get("srcPackages") or {}).items():
        cves = st.cves(src)
        if not cves:
            continue
        inst = entry.get("version") or ""
        for cid, per in cves.items():
            r = per.get(suite)
            if not r or (cid, src) in seen:
                continue
            seen.add((cid, src))
            v = _vuln(cid, src, inst, r)
            v["classification"] = classify_release(
                r.get("status"),
                r.get("sec"),
                r.get("arc"),
                inst,
                r.get("fver"),
                nodsa_reason=r.get("nodsa_reason"),
                kernel=src.startswith("linux"),
            )
            vulns.append(v)
    vulns.extend(_kernel_vulns(scan, st, suite, seen))
    return vulns


def match_ubuntu(scan: dict, oval, codename: str) -> list[dict]:
    """scan + OVAL view -> vulns. OVAL is keyed by BINARY package, so walk
    `packages`. inst < fix -> update-available, else fixed (OVAL carries no
    status: the fix version is the reliable datum)."""
    get = oval.get if isinstance(oval, dict) else oval.cves
    vulns: list[dict] = []
    seen: set = set()
    for name, p in (scan.get("packages") or {}).items():
        inst = (p or {}).get("version") or ""
        cves = get(name)
        if not cves:
            continue
        for cve, per in cves.items():
            r = per.get(codename)
            if not r or not r.get("sec") or (cve, name) in seen:
                continue
            seen.add((cve, name))
            sec = r["sec"]
            vulns.append(
                {
                    "id": cve,
                    "package": name,
                    "installed": inst,
                    "fixed": sec,
                    "severity": r.get("sev"),
                    "classification": (
                        "update-available" if vercmp(inst, sec) < 0 else "fixed"
                    ),
                }
            )
    return vulns


# Buckets that mean "vulnerable and no apt fix available right now".
OPEN_NO_FIX = ("unfixed", "debian-wont-fix", "unfixable-release", "undetermined")
