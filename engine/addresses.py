"""Crypto address extraction and address-poisoning heuristics.

Address poisoning: an attacker sends an email containing a wallet address that
matches the first and last characters of a real address but differs in the
middle, hoping the victim copies the wrong one. We also detect invisible
zero-width characters (used to make fake addresses look identical), truncated
addresses, and lookalikes of the user's own saved addresses.
"""

import re
from typing import List, Tuple

from .models import Finding

ADDR_PATTERNS = [
    ("ETH", re.compile(r"(?<![0-9a-fA-Fx])0x[a-fA-F0-9]{40}(?![0-9a-fA-F])")),
    ("BTC", re.compile(r"(?<![A-Za-z0-9])[13][a-km-zA-HJ-NP-Z1-9]{25,34}(?![A-Za-z0-9])")),
    ("BTC", re.compile(r"(?<![A-Za-z0-9])bc1[a-z0-9]{25,62}(?![A-Za-z0-9])", re.I)),
    ("TRX", re.compile(r"(?<![A-Za-z0-9])T[a-km-zA-HJ-NP-Z1-9]{33}(?![A-Za-z0-9])")),
]

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
TRUNCATED_RE = re.compile(
    r"(0x[a-fA-F0-9]{4,8}|[13][a-km-zA-HJ-NP-Z1-9]{3,6})[\u2026.]{2,3}"
    r"([a-fA-F0-9]{4,8}|[a-km-zA-HJ-NP-Z1-9]{4,6})"
)

HOMOGLYPHS = [
    set("0Oo"),
    set("1lI"),
    set("5Ss"),
    set("2Zz"),
    set("8B"),
    set("6G"),
    set("9gq"),
]

PAYMENT_WORDS = (
    "send",
    "transfer",
    "deposit",
    "payment",
    "pay ",
    "copy",
    "withdraw",
    "wallet",
)


def extract_addresses(text: str) -> List[Tuple[str, str]]:
    """Return unique (chain, address) tuples found in the text."""
    found, seen = [], set()
    for chain, pattern in ADDR_PATTERNS:
        for m in pattern.finditer(text or ""):
            addr = m.group(0)
            key = (chain, addr.lower())
            if key not in seen:
                seen.add(key)
                found.append((chain, addr))
    return found


def _homoglyph_only_diff(a: str, b: str) -> bool:
    if len(a) != len(b) or a == b:
        return False
    diffs = [(x, y) for x, y in zip(a, b) if x != y]
    if not 1 <= len(diffs) <= 3:
        return False
    return all(any(x in s and y in s for s in HOMOGLYPHS) for x, y in diffs)


def _lookalike_reason(a: str, b: str):
    """Return a reason if two addresses are suspiciously similar, else None."""
    if a.lower() == b.lower():
        return None  # same address (ETH checksum case does not change the address)
    n, m = 6, 6
    if len(a) >= n + m and len(b) >= n + m:
        if a[:n].lower() == b[:n].lower() and a[-m:].lower() == b[-m:].lower():
            return "same first/last characters, different middle"
    if _homoglyph_only_diff(a.lower(), b.lower()):
        return "only lookalike characters differ (0/O, 1/l, 5/S, ...)"
    return None


def analyze(text: str, rules) -> List[Finding]:
    findings = []
    text = text or ""

    if ZERO_WIDTH_RE.search(text):
        findings.append(
            Finding(
                category="address_poisoning",
                severity="high",
                title="Hidden zero-width characters found",
                detail=(
                    "Invisible Unicode characters can make a fake wallet address "
                    "look identical to the real one. Copy addresses only from a "
                    "trusted source and verify them character by character."
                ),
            )
        )

    addresses = extract_addresses(text)
    known = set(rules.get("known_poisoned", []))
    watched = rules.get("watched_addresses", [])

    for _chain, addr in addresses:
        if addr.lower() in known:
            findings.append(
                Finding(
                    category="address_poisoning",
                    severity="critical",
                    title="Known poisoned address",
                    detail=(
                        "This address is on the known-poisoned list. Do not send "
                        "funds to it under any circumstances."
                    ),
                    evidence=[addr],
                )
            )
        for watched_addr in watched:
            if not watched_addr or watched_addr.lower() == addr.lower():
                continue
            reason = _lookalike_reason(addr, watched_addr)
            if reason:
                findings.append(
                    Finding(
                        category="address_poisoning",
                        severity="critical",
                        title="Address resembles one of your saved addresses",
                        detail=(
                            f"Email address '{addr}' looks like your saved address "
                            f"'{watched_addr}' ({reason}). Verify before sending funds."
                        ),
                        evidence=[addr, watched_addr],
                    )
                )

    seen_pairs = set()
    for i in range(len(addresses)):
        for j in range(i + 1, len(addresses)):
            (chain_a, addr_a), (chain_b, addr_b) = addresses[i], addresses[j]
            if chain_a != chain_b:
                continue
            reason = _lookalike_reason(addr_a, addr_b)
            if not reason:
                continue
            key = tuple(sorted([addr_a.lower(), addr_b.lower()]))
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            findings.append(
                Finding(
                    category="address_poisoning",
                    severity="critical",
                    title="Lookalike wallet addresses in the same email",
                    detail=(
                        "Two addresses share a prefix/suffix but differ in the "
                        f"middle ({reason}). This is the classic address-poisoning trick."
                    ),
                    evidence=[addr_a, addr_b],
                )
            )

    if TRUNCATED_RE.search(text):
        findings.append(
            Finding(
                category="address_poisoning",
                severity="medium",
                title="Truncated wallet address",
                detail=(
                    "Abbreviated addresses hide the middle characters where fake "
                    "addresses usually differ. Ask for the full address and verify it."
                ),
            )
        )

    lowered = text.lower()
    if addresses and any(w in lowered for w in PAYMENT_WORDS):
        findings.append(
            Finding(
                category="address_poisoning",
                severity="low",
                title="Payment instructions with a wallet address",
                detail=(
                    "This email asks you to send crypto to an address. Double-check "
                    "every character, or verify the address through a second channel."
                ),
                evidence=[addr for _, addr in addresses[:3]],
            )
        )

    return findings
