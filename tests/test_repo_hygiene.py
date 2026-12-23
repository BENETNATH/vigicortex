"""The repository carries no site-specific data (IP addresses, mail addresses, secrets, owner names)."""

import ipaddress
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "fixtures", "venv", ".venv"}
TEXT_EXT = {
    ".py",
    ".md",
    ".sh",
    ".toml",
    ".txt",
    ".html",
    ".css",
    ".js",
    ".service",
    ".timer",
    ".example",
    ".yml",
    "",
}
ALLOWED_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "0.0.0.0/32",
        "::1/128",  # loopback, any
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "2001:db8::/32",  # documentation ranges
        "10.0.0.0/11",
    )
]  # the only private range for examples
# whole private blocks may be named in CIDR notation ("10.0.0.0/8" in an allow-list example)
WHOLE_BLOCKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
IP4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
SECRET = re.compile(
    r"(vc[a-z]_[A-Za-z0-9_-]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16})"
)


def files():
    for p in ROOT.rglob("*"):
        if (
            p.is_file()
            and not (set(p.relative_to(ROOT).parts) & SKIP_DIRS)
            and p.suffix in TEXT_EXT
            and p.name != ".hygiene-forbidden"
        ):
            try:
                yield p, p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue


def address_problem(ip_text: str, after: str) -> str:
    """'' when the literal is fine, else why. `after` is the text right after the address."""
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return ""  # version strings such as 1.2.3.4.5
    if any(
        ip_text + "/" + b.split("/")[1] == b and after.startswith("/" + b.split("/")[1])
        for b in WHOLE_BLOCKS
    ):
        return ""
    if any(ip in n for n in ALLOWED_NETS):
        return ""
    return "private" if ip.is_private else "public"


def test_no_real_ip_addresses():
    bad = []
    for p, text in files():
        if p.name == "test_repo_hygiene.py":
            continue
        for m in IP4.finditer(text):
            why = address_problem(m.group(1), text[m.end() : m.end() + 4])
            if not why or "version" in text[max(0, m.start() - 30) : m.start()].lower():
                continue
            rel = str(p.relative_to(ROOT))
            # tests use a few public-looking literals as hostile input samples; private
            # addresses are checked everywhere, tests included (a real network leaks there too)
            if why == "public" and rel.startswith("tests/"):
                continue
            bad.append((rel, m.group(1)))
    assert not bad, bad


def test_the_address_check_catches_real_networks():
    for real in ("192.168.50.10", "10.200.3.4", "172.20.1.1"):
        assert address_problem(real, "") == "private", real
    assert address_problem("8.8.8.8", "") == "public"
    for ok, after in (
        ("192.0.2.10", ""),
        ("10.1.0.5", ""),
        ("127.0.0.1", ""),
        ("10.0.0.0", "/8 "),
        ("192.168.0.0", "/16"),
    ):
        assert address_problem(ok, after) == "", ok


def test_no_real_mail_addresses():
    bad = [
        (str(p.relative_to(ROOT)), m.group(0))
        for p, text in files()
        for m in EMAIL.finditer(text)
        if not re.search(r"@example\.(org|com|net)$", m.group(0))
        and "@" not in m.group(0).split("@")[0]
        and not m.group(0).startswith(("git@",))
    ]
    bad = [b for b in bad if not re.search(r"@\w+\.(service|timer|sock|py|sh)$", b[1])]
    assert not bad, bad


def test_no_secrets_or_owner_specific_names():
    bad = []
    for p, text in files():
        if p.name == "test_repo_hygiene.py":
            continue
        for m in SECRET.finditer(text):
            if "x" * 20 in m.group(0) or "A" * 20 in m.group(0):
                continue  # obviously fake test tokens
            bad.append((str(p.relative_to(ROOT)), m.group(0)[:20]))
        for word in forbidden_words():
            if word.lower() in text.lower():
                bad.append(
                    (str(p.relative_to(ROOT)), "a word from the private forbidden list")
                )
    assert not bad, bad


def forbidden_words() -> list[str]:
    """Names that must never appear (your organisation, internal domains, host names), kept OUT of
    the repository so that the list itself does not leak them: one per line in the git-ignored
    file `.hygiene-forbidden` at the top of your checkout, and/or comma-separated in the
    HYGIENE_FORBIDDEN environment variable."""
    words = [w.strip() for w in os.environ.get("HYGIENE_FORBIDDEN", "").split(",")]
    local = ROOT / ".hygiene-forbidden"
    if local.is_file():
        words += [
            w.strip()
            for w in local.read_text(encoding="utf-8").splitlines()
            if not w.startswith("#")
        ]
    return [w for w in words if len(w) >= 3]


def test_private_forbidden_list_is_applied(monkeypatch):
    monkeypatch.setenv("HYGIENE_FORBIDDEN", "Example-Lab, x")
    assert forbidden_words() == ["Example-Lab"] or "Example-Lab" in forbidden_words()


def test_dependency_lock_pins_every_hub_dependency():
    """deploy/requirements.lock (scripts/lock-deps.sh) must cover pyproject.toml: install-hub.sh
    installs ONLY the lock, with --require-hashes."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r"^dependencies = \[(.*?)^\]", text, re.DOTALL | re.MULTILINE)
    assert m is not None
    block = m.group(1)
    wanted = {
        re.split(r"[<>=!~\[; ]", d, maxsplit=1)[0].lower()
        for d in re.findall(r'"([^"]+)"', block)
    }
    lock = (ROOT / "deploy" / "requirements.lock").read_text(encoding="utf-8")
    pinned = {
        m.group(1).lower()
        for m in re.finditer(r"^([A-Za-z0-9_.-]+)==\S+", lock, re.MULTILINE)
    }
    assert wanted | {"setuptools"} <= pinned, sorted(wanted - pinned)
    for line in lock.splitlines():
        if re.match(r"^[A-Za-z0-9_.-]+==", line):
            assert line.rstrip().endswith("\\"), (
                "pin without hashes: " + line
            )  # hashes follow
