"""Priority #3: impersonation scam detection."""

from typing import List

from . import domains as d
from .models import EmailInput, Finding

FREE_MAIL = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "icloud.com", "protonmail.com", "proton.me", "aol.com", "mail.ru",
    "gmx.com", "yandex.com", "zoho.com",
}

SUPPORT_WORDS = (
    "support", "helpdesk", "help desk", "security team", "security",
    "admin", "administrator", "customer care", "customer service",
    "compliance", "kyc", "official team",
)

EXEC_SCAM_PHRASES = [
    ("wire transfer", "high"),
    ("bank transfer", "medium"),
    ("do not discuss", "medium"),
    ("keep this between us", "medium"),
    ("confidential", "low"),
    ("as soon as possible", "low"),
    ("urgent", "low"),
    ("i need you to", "low"),
]

FRIEND_SCAM_PHRASES = [
    ("i need your help", "medium"),
    ("can't call right now", "medium"),
    ("cant call right now", "medium"),
    ("my phone is broken", "medium"),
    ("send me bitcoin", "high"),
    ("send me crypto", "high"),
    ("send me eth", "high"),
    ("don't tell anyone", "medium"),
    ("it's urgent", "low"),
]


def analyze(email: EmailInput, rules) -> List[Finding]:
    findings: List[Finding] = []
    legit = rules.get("legit_domains", [])

    sender_host = ""
    if "@" in email.sender_email:
        sender_host = email.sender_email.split("@")[-1].lower().strip()
    name_l = (email.sender_name or "").lower()

    # Brand name in the display name but sent from a non-official domain.
    for brand in legit:
        brand_sld = d.registrable(brand)[1]
        if not brand_sld or brand_sld not in name_l:
            continue
        if not any(d.domain_matches(sender_host, b) for b in legit):
            findings.append(
                Finding(
                    category="impersonation",
                    severity="high",
                    title=(
                        "Sender name claims a crypto brand but the email "
                        "domain is different"
                    ),
                    detail=(
                        f"Display name '{email.sender_name}' mentions "
                        f"'{brand_sld}', but it was sent from "
                        f"'{sender_host or 'an unknown domain'}'. Official mail "
                        "never comes from a random domain."
                    ),
                    evidence=[f"{email.sender_name} <{email.sender_email}>"],
                )
            )
        break

    # A "support" identity from a free mailbox provider.
    if sender_host in FREE_MAIL and any(w in name_l for w in SUPPORT_WORDS):
        findings.append(
            Finding(
                category="impersonation",
                severity="high",
                title="'Support' identity sent from a free email provider",
                detail=(
                    f"'{email.sender_name}' uses {sender_host}. Real exchanges "
                    "and wallet providers do not run support from free mailboxes."
                ),
                evidence=[email.sender_email],
            )
        )

    # Reply-To points somewhere else entirely.
    if email.reply_to and sender_host:
        reply_host = email.reply_to.split("@")[-1].lower().strip()
        if reply_host and reply_host != sender_host:
            findings.append(
                Finding(
                    category="impersonation",
                    severity="medium",
                    title="Reply-To goes to a different domain",
                    detail=(
                        f"Replies would go to '{reply_host}', not '{sender_host}'. "
                        "This is a common way to hijack conversations."
                    ),
                    evidence=[email.reply_to],
                )
            )

    text = f"{email.subject}\n{email.body or d.html_to_text(email.html)}".lower()
    for phrase, severity in EXEC_SCAM_PHRASES + FRIEND_SCAM_PHRASES:
        if phrase in text:
            findings.append(
                Finding(
                    category="impersonation",
                    severity=severity,
                    title=f'Social-engineering phrase: "{phrase}"',
                    detail=(
                        "Scammers impersonating executives, friends or support "
                        "staff use these phrases to create urgency."
                    ),
                )
            )

    return findings
