"""Polls a dedicated Gmail inbox over IMAP and pushes verdicts via ntfy.sh.

This is the phone flow: forward any suspicious email to your scan inbox, and
the watcher sends a push notification with the verdict to your phone.
"""

import imaplib
import os
import time

import requests

from .detector import scan_email
from .eml import parse_message

VERDICT_PRIORITY = {
    "critical": "urgent",
    "high_risk": "high",
    "suspicious": "default",
    "safe": "low",
}
VERDICT_TAGS = {
    "critical": "rotating_light",
    "high_risk": "warning",
    "suspicious": "mag",
    "safe": "white_check_mark",
}


def _push_ntfy(topic: str, result, subject: str, sender: str) -> None:
    if not topic:
        return
    lines = [
        f"From: {sender}",
        f"Subject: {subject}",
        f"Verdict: {result.verdict.upper()} ({result.risk_score}/100)",
    ]
    for finding in result.findings[:5]:
        lines.append(f"- [{finding.severity}] {finding.title}")
    if not result.findings:
        lines.append("No fraud indicators found.")
    requests.post(
        f"https://ntfy.sh/{topic}",
        data="\n".join(lines).encode("utf-8"),
        headers={
            "Title": f"Crypto scan: {result.verdict.upper()}",
            "Priority": VERDICT_PRIORITY.get(result.verdict, "default"),
            "Tags": VERDICT_TAGS.get(result.verdict, "shield"),
        },
        timeout=15,
    )


def poll_once(address: str, password: str, imap_host: str, ntfy_topic: str,
              mark_seen: bool = True) -> int:
    """Scan every unseen email in the INBOX. Returns the number scanned."""
    count = 0
    with imaplib.IMAP4_SSL(imap_host) as imap:
        imap.login(address, password)
        imap.select("INBOX")
        status, data = imap.search(None, "UNSEEN")
        if status != "OK":
            return 0
        for num in data[0].split():
            status, msg_data = imap.fetch(num, "(RFC822)")
            if status != "OK" or not msg_data or not isinstance(msg_data[0], tuple):
                continue
            msg = parse_message_from_bytes(msg_data[0][1])
            result = scan_email(msg)
            count += 1
            print(
                f"[watcher] '{msg.subject[:60]}' from {msg.sender_email} "
                f"-> {result.verdict} ({result.risk_score}/100)"
            )
            try:
                _push_ntfy(
                    ntfy_topic,
                    result,
                    msg.subject,
                    f"{msg.sender_name} <{msg.sender_email}>",
                )
            except requests.RequestException as exc:
                print(f"[watcher] ntfy push failed: {exc}")
            if mark_seen:
                imap.store(num, "+FLAGS", "\\Seen")
    return count


def parse_message_from_bytes(raw: bytes):
    from email import message_from_bytes

    return parse_message(message_from_bytes(raw))


def run_watcher(interval=None) -> None:
    address = os.environ.get("FF_SCAN_EMAIL", "")
    password = os.environ.get("FF_SCAN_APP_PASSWORD", "")
    imap_host = os.environ.get("FF_IMAP_HOST", "imap.gmail.com")
    ntfy_topic = os.environ.get("FF_NTFY_TOPIC", "")
    interval = interval or int(os.environ.get("FF_POLL_SECONDS", "30"))

    if not address or not password:
        raise SystemExit(
            "Set FF_SCAN_EMAIL and FF_SCAN_APP_PASSWORD (Gmail app password) "
            "to run the watcher."
        )

    print(
        f"[watcher] polling {address} every {interval}s "
        f"(ntfy topic: {ntfy_topic or 'disabled'})"
    )
    while True:
        try:
            poll_once(address, password, imap_host, ntfy_topic)
        except imaplib.IMAP4.error as exc:
            print(f"[watcher] IMAP error: {exc}")
        except Exception as exc:  # keep the loop alive
            print(f"[watcher] error: {exc}")
        time.sleep(interval)
