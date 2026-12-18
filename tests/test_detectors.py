"""Detection tests. Run with `python tests/test_detectors.py` or `pytest`."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.detector import scan_email  # noqa: E402
from engine.models import EmailInput  # noqa: E402


def scan(**kwargs):
    return scan_email(EmailInput(**kwargs))


def test_phishing_lookalike_link():
    result = scan(
        sender_name="Binance Security",
        sender_email="security@binance-secure-login.com",
        subject="Security alert: unusual sign-in detected",
        body=(
            "We detected suspicious activity. Verify your account within 24 "
            "hours: https://binance-secure-login.com/verify"
        ),
    )
    categories = {f.category for f in result.findings}
    assert "phishing" in categories
    assert result.verdict in ("high_risk", "critical")


def test_impersonation_support_from_free_mail():
    result = scan(
        sender_name="Coinbase Support",
        sender_email="coinbase.support@gmail.com",
        subject="Your account is limited",
        body="Dear customer, our team needs to confirm your identity. Please reply.",
    )
    categories = {f.category for f in result.findings}
    assert "impersonation" in categories


def test_airdrop_send_get_scam():
    result = scan(
        sender_name="ETH Airdrop Team",
        sender_email="team@eth-airdrop-rewards.xyz",
        subject="You have been selected for the exclusive airdrop",
        body=(
            "Send 1 ETH and receive 2 ETH back! Claim now, limited time "
            "offer: https://eth-airdrop-rewards.xyz/claim"
        ),
    )
    categories = {f.category for f in result.findings}
    assert "airdrop" in categories
    assert result.risk_score >= 40


def test_recovery_seed_phrase_request():
    result = scan(
        sender_name="MetaMask Support",
        sender_email="help@metamask-wallet-validation.com",
        subject="Wallet validation required",
        body=(
            "To restore access to your wallet, reply with your 12-word "
            "seed phrase."
        ),
    )
    categories = {f.category for f in result.findings}
    assert "recovery" in categories
    assert result.verdict == "critical"


def test_address_poisoning_lookalike_pair():
    real = "0x1234567890abcdef1234567890abcdef1234abcd"
    fake = "0x1234567890abcdef1234f67890abcdef1234abcd"
    result = scan(
        sender_name="Vendor Billing",
        sender_email="billing@vendor-example.com",
        subject="Updated payment address",
        body=(
            f"Hi, please use our new USDT address for the next payment: "
            f"{fake}\nOld address for reference: {real}"
        ),
    )
    categories = {f.category for f in result.findings}
    assert "address_poisoning" in categories
    assert result.verdict == "critical"


def test_zero_width_characters_flagged():
    result = scan(
        sender_name="Friend",
        sender_email="friend@example.com",
        subject="my wallet",
        body="send to 0x1234567890abcdef\u200b1234567890abcdef1234abcd",
    )
    categories = {f.category for f in result.findings}
    assert "address_poisoning" in categories


def test_legit_email_is_safe():
    result = scan(
        sender_name="Alice",
        sender_email="alice@example.com",
        subject="Lunch tomorrow?",
        body="Hey! Want to grab lunch tomorrow at noon? Let me know.",
    )
    assert result.verdict == "safe"
    assert result.risk_score < 20


def test_dangerous_attachment_flagged():
    result = scan(
        sender_name="Ledger Support",
        sender_email="support@ledger-update.example",
        subject="Important firmware update",
        body="Please open the attached updater to secure your wallet.",
        attachments=["LedgerFirmwareUpdate.exe"],
    )
    categories = {f.category for f in result.findings}
    assert "phishing" in categories


if __name__ == "__main__":
    failures = 0
    tests = sorted(
        (name, fn)
        for name, fn in globals().items()
        if name.startswith("test_") and callable(fn)
    )
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except AssertionError as exc:
            failures += 1
            print(f"FAIL {name}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} tests passed")
    sys.exit(1 if failures else 0)
