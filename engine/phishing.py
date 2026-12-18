"""Priority #1: crypto phishing email detection."""

from typing import List

from . import domains as d
from .models import EmailInput, Finding

PHISHING_PHRASES = [
    ("verify your account", "high"),
    ("account has been suspended", "high"),
    ("account will be locked", "high"),
    ("account will be suspended", "high"),
    ("click here to verify", "high"),
    ("your funds are at risk", "high"),
    ("unusual sign-in", "medium"),
    ("suspicious activity", "medium"),
    ("security alert", "medium"),
    ("confirm your identity", "medium"),
    ("update your payment", "medium"),
    ("immediate action required", "medium"),
    ("urgent action required", "medium"),
    ("unauthorized login", "medium"),
    ("restore access", "medium"),
    ("account verification required", "medium"),
]

RISKY_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq",
    "work", "click", "link", "live", "shop", "buzz", "icu",
}


def analyze(email: EmailInput, links: List[str], rules) -> List[Finding]:
    findings: List[Finding] = []
    text = f"{email.subject}\n{email.body or d.html_to_text(email.html)}".lower()
    legit = rules.get("legit_domains", [])

    for phrase, severity in PHISHING_PHRASES:
        if phrase in text:
            findings.append(
                Finding(
                    category="phishing",
                    severity=severity,
                    title=f'Phishing phrase: "{phrase}"',
                    detail=(
                        "This wording is common in crypto phishing emails. "
                        "Do not click links or enter credentials."
                    ),
                )
            )

    sender_host = ""
    if "@" in email.sender_email:
        sender_host = email.sender_email.split("@")[-1].lower().strip()

    for brand in legit:
        reason = d.domain_lookalike(sender_host, brand)
        if reason:
            findings.append(
                Finding(
                    category="phishing",
                    severity="critical",
                    title="Sender domain imitates a known crypto brand",
                    detail=f"The sender address looks like a fake of {brand}: {reason}.",
                    evidence=[email.sender_email],
                )
            )
            break

    flagged = set()
    for link in links:
        host = d.get_domain(link)
        if not host:
            continue
        if d.is_ip(host):
            findings.append(
                Finding(
                    category="phishing",
                    severity="high",
                    title="Link points to a raw IP address",
                    detail=(
                        f"'{link}' uses an IP address instead of a domain — "
                        "typical of phishing kits."
                    ),
                    evidence=[link],
                )
            )
            continue
        if "xn--" in host:
            findings.append(
                Finding(
                    category="phishing",
                    severity="high",
                    title="Link uses a punycode (internationalized) domain",
                    detail=(
                        f"'{link}' may display as a different domain than it "
                        "really is."
                    ),
                    evidence=[link],
                )
            )
            continue
        for brand in legit:
            reason = d.domain_lookalike(host, brand)
            if reason:
                if link not in flagged:
                    flagged.add(link)
                    findings.append(
                        Finding(
                            category="phishing",
                            severity="high",
                            title="Link imitates a known crypto brand",
                            detail=f"{reason}.",
                            evidence=[link],
                        )
                    )
                break
        tld = host.rsplit(".", 1)[-1]
        if tld in RISKY_TLDS and any(
            w in text for w in ("wallet", "crypto", "airdrop", "reward", "verify")
        ):
            if link not in flagged:
                flagged.add(link)
                findings.append(
                    Finding(
                        category="phishing",
                        severity="medium",
                        title="Link uses a high-abuse domain ending",
                        detail=f"'{link}' uses '.{tld}', often used in crypto scams.",
                        evidence=[link],
                    )
                )

    for href, anchor_text in d.extract_anchors(email.html):
        host = d.get_domain(href)
        if not host:
            continue
        anchor_l = anchor_text.lower()
        for brand in legit:
            if brand in anchor_l and not d.domain_matches(host, brand):
                findings.append(
                    Finding(
                        category="phishing",
                        severity="high",
                        title="Link text doesn't match its destination",
                        detail=(
                            f"Text mentions '{brand}' but the link goes to "
                            f"'{host}'."
                        ),
                        evidence=[href],
                    )
                )
                break

    return findings
