"""Priority #7: account recovery / wallet verification scam detection."""

from typing import List

from . import domains as d
from .models import EmailInput, Finding

# Any request for these is always an attempt to steal funds.
CRITICAL_PHRASES = [
    "seed phrase",
    "recovery phrase",
    "secret phrase",
    "private key",
    "mnemonic",
    "12-word",
    "24-word",
    "wallet password",
    "keystore file",
    "recovery seed",
]

HIGH_PHRASES = [
    "validate your wallet",
    "wallet validation",
    "sync your wallet",
    "restore your wallet",
    "unlock your account",
    "verify your wallet",
    "kyc verification",
    "identity verification required",
    "re-verify",
    "reverify",
    "wallet upgrade",
    "migration required",
]


def analyze(email: EmailInput, rules) -> List[Finding]:
    findings: List[Finding] = []
    text = f"{email.subject}\n{email.body or d.html_to_text(email.html)}".lower()

    for phrase in CRITICAL_PHRASES:
        if phrase in text:
            findings.append(
                Finding(
                    category="recovery",
                    severity="critical",
                    title=f'Request for secret wallet data: "{phrase}"',
                    detail=(
                        "No legitimate company will ever ask for your seed "
                        "phrase, recovery phrase, or private key by email. "
                        "This is always an attempt to steal your funds."
                    ),
                )
            )

    for phrase in HIGH_PHRASES:
        if phrase in text:
            findings.append(
                Finding(
                    category="recovery",
                    severity="high",
                    title=f'Account-recovery scam wording: "{phrase}"',
                    detail=(
                        "Crypto 'wallet validation' and 'account unlock' emails "
                        "are scams designed to capture your credentials or seed "
                        "phrase."
                    ),
                )
            )

    return findings
