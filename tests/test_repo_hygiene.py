"""F13: the repository carries no site-specific data (IPs, mail addresses, secrets, owner names)."""

import ipaddress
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
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",  # private / loopback examples
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "0.0.0.0/32",  # RFC 5737 documentation ranges
        "2001:db8::/32",
        "::1/128",
    )
]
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
        ):
            try:
                yield p, p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue


def test_no_public_ip_addresses():
    bad = []
    for p, text in files():
        for m in IP4.finditer(text):
            try:
                ip = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue  # version strings such as 1.2.3.4.5
            if (
                not any(ip in n for n in ALLOWED_NETS)
                and p.name != "test_repo_hygiene.py"
            ):
                if "version" in text[max(0, m.start() - 30) : m.start()].lower():
                    continue
                bad.append((str(p.relative_to(ROOT)), m.group(1)))
    # test files use a few arbitrary public-looking literals only as hostile input samples
    bad = [b for b in bad if not b[0].startswith("tests/")]
    assert not bad, bad


def test_no_real_mail_addresses():
    bad = [
        (str(p.relative_to(ROOT)), m.group(0))
        for p, text in files()
        for m in EMAIL.finditer(text)
        if not re.search(
            r"@(example\.(org|com|net)|anthropic\.com|mistral\.ai)$", m.group(0)
        )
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
        if re.search(r"benetnath|igbmc|unistra", text, re.IGNORECASE):
            bad.append((str(p.relative_to(ROOT)), "owner-specific name"))
    assert not bad, bad
