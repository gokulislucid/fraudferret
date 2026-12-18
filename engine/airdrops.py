"""Priority #5: fake airdrop / giveaway detection."""

import re
from typing import List

from . import domains as d
from .models import EmailInput, Finding

AIRDROP_PHRASES = [
    ("airdrop", "medium"),
    ("free tokens", "high"),
    ("claim your reward", "high"),
    ("claim your tokens", "high"),
    ("connect your wallet", "high"),
    ("connect wallet to claim", "high"),
    ("double your", "high"),
    ("you have been selected", "high"),
    ("unclaimed tokens", "high"),
    ("congratulations, you won", "high"),
    ("congratulations! you won", "high"),
    ("claim now", "medium"),
    ("giveaway", "medium"),
    ("exclusive reward", "medium"),
    ("reward is waiting", "medium"),
    ("free mint", "medium"),
    ("whitelist spot", "medium"),
    ("limited time offer", "low"),
    ("within 24 hours", "low"),
]

SEND_GET_RE = re.compile(
    r"send\s+(?:us\s+)?(?:\d[\d.,]*\s*)?"
    r"(?:eth|btc|sol|usdt|usdc|bnb|doge|crypto|coins?)?\s*"
    r"(?:and|to)?\s*(?:receive|get|earn|double|back)",
    re.I,
)

ADDRESS_RE = re.compile(
    r"0x[a-fA-F0-9]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,62}",
    re.I,
)


def analyze(email: EmailInput, rules) -> List[Finding]:
    findings: List[Finding] = []
    text = f"{email.subject}\n{email.body or d.html_to_text(email.html)}"
    text_l = text.lower()

    hits = [(phrase, severity) for phrase, severity in AIRDROP_PHRASES if phrase in text_l]
    for phrase, severity in hits:
        findings.append(
            Finding(
                category="airdrop",
                severity=severity,
                title=f'Airdrop/giveaway phrase: "{phrase}"',
                detail=(
                    "Fake airdrops and giveaways are a classic crypto scam. "
                    "Legitimate projects never ask you to send crypto or connect "
                    "a wallet from an email."
                ),
            )
        )

    send_get = SEND_GET_RE.search(text)
    if send_get:
        findings.append(
            Finding(
                category="airdrop",
                severity="critical",
                title="'Send crypto to receive more' pattern",
                detail=(
                    "No legitimate airdrop requires you to send funds first. "
                    "This is always a scam."
                ),
                evidence=[send_get.group(0)],
            )
        )

    has_address = bool(ADDRESS_RE.search(text))
    has_link = bool(re.search(r"https?://", text, re.I))
    if hits and (has_address or has_link):
        findings.append(
            Finding(
                category="airdrop",
                severity="medium",
                title="Airdrop claim includes a wallet address or link",
                detail=(
                    "Claim links and 'reward' addresses in emails are the "
                    "delivery mechanism for wallet drainers."
                ),
            )
        )

    return findings
