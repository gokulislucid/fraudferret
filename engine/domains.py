"""URL and domain helpers used by the phishing / impersonation checks."""

import re
from urllib.parse import urlsplit

URL_RE = re.compile(r'https?://[^\s<>"\')\]]+', re.I)
HREF_RE = re.compile(r'href\s*=\s*["\']([^"\']+)["\']', re.I)
ANCHOR_RE = re.compile(
    r'<a\s[^>]*href\s*=\s*["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.I | re.S
)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")

# Very generic brand SLDs are too noisy for the "contains the brand" heuristic.
GENERIC_CONTAINS_SKIP = {"crypto"}

# Common two-label public suffixes (small approximation, good enough for heuristics).
_TWO_LABEL_SUFFIXES = {"co", "com", "org", "net", "gov", "edu", "ac"}


def html_to_text(html: str) -> str:
    if not html:
        return ""
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html)
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</p>", "\n", text)
    text = TAG_RE.sub(" ", text)
    return WS_RE.sub(" ", text).strip()


def extract_links(body: str, html: str):
    """Collect http(s) links from plain text and HTML href attributes."""
    links = []
    for m in URL_RE.finditer(body or ""):
        links.append(m.group(0).rstrip(".,;:!?\"')]"))
    for m in HREF_RE.finditer(html or ""):
        links.append(m.group(1).strip())
    seen, out = set(), []
    for link in links:
        if not link.lower().startswith(("http://", "https://")):
            continue
        if link not in seen:
            seen.add(link)
            out.append(link)
    return out


def extract_anchors(html: str):
    """Return (href, anchor_text) pairs from HTML."""
    anchors = []
    for m in ANCHOR_RE.finditer(html or ""):
        text = WS_RE.sub(" ", TAG_RE.sub("", m.group(2))).strip()
        anchors.append((m.group(1).strip(), text))
    return anchors


def get_domain(url: str) -> str:
    try:
        host = urlsplit(url).hostname or ""
        return host.lower().strip(".")
    except ValueError:
        return ""


def registrable(domain: str):
    """Small public-suffix approximation. Returns (registrable_domain, second_level_label)."""
    labels = [l for l in (domain or "").lower().strip(".").split(".") if l]
    if len(labels) < 2:
        joined = ".".join(labels)
        return joined, joined
    if (
        len(labels) >= 3
        and labels[-2] in _TWO_LABEL_SUFFIXES
        and len(labels[-1]) == 2
    ):
        return ".".join(labels[-3:]), labels[-3]
    return ".".join(labels[-2:]), labels[-2]


def is_ip(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host or ""))


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(
                min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            )
        prev = cur
    return prev[-1]


def domain_matches(host: str, legit: str) -> bool:
    host = (host or "").lower().strip(".")
    legit = legit.lower().strip(".")
    return bool(host) and (host == legit or host.endswith("." + legit))


def domain_lookalike(host: str, legit: str):
    """Return a human-readable reason if `host` looks like a fake of `legit`."""
    if not host or not legit or domain_matches(host, legit):
        return None
    reg_domain, sld = registrable(host)
    legit_reg, legit_sld = registrable(legit)
    if reg_domain == legit_reg:
        return None
    # Brand registrable domain hidden inside a longer host, e.g. coinbase.com.evil.xyz
    if legit_reg in host:
        return (
            f"host '{host}' includes '{legit_reg}' but the real domain is '{reg_domain}'"
        )
    # Brand embedded in a different registrable domain, e.g. binance-login.xyz
    if legit_sld not in GENERIC_CONTAINS_SKIP and legit_sld in sld:
        return f"domain '{host}' contains '{legit_sld}' but is not '{legit}'"
    # Typo-squats, e.g. binanse.com
    if levenshtein(sld, legit_sld) <= 2:
        return f"domain '{host}' is very similar to '{legit}'"
    return None
