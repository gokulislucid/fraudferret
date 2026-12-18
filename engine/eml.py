"""Parse raw RFC822 email messages (.eml) into EmailInput objects."""

from email import message_from_bytes
from email.header import decode_header
from email.message import Message
from email.utils import parseaddr
from typing import List, Optional, Tuple

from .models import EmailInput


def decode_mime_header(value: Optional[str]) -> str:
    if not value:
        return ""
    parts = []
    for chunk, charset in decode_header(value):
        if isinstance(chunk, bytes):
            try:
                parts.append(chunk.decode(charset or "utf-8", errors="replace"))
            except LookupError:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(chunk)
    return "".join(parts)


def extract_body(msg: Message) -> Tuple[str, str, List[str]]:
    """Return (text_body, html_body, attachment_filenames)."""
    text_parts, html_parts, attachments = [], [], []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition") or "")
            filename = part.get_filename()
            if filename:
                attachments.append(decode_mime_header(filename))
                continue
            if content_type == "text/plain" and "attachment" not in disposition:
                payload = part.get_payload(decode=True) or b""
                text_parts.append(
                    payload.decode(
                        part.get_content_charset() or "utf-8", errors="replace"
                    )
                )
            elif content_type == "text/html" and "attachment" not in disposition:
                payload = part.get_payload(decode=True) or b""
                html_parts.append(
                    payload.decode(
                        part.get_content_charset() or "utf-8", errors="replace"
                    )
                )
    else:
        payload = msg.get_payload(decode=True) or b""
        body = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
        if msg.get_content_type() == "text/html":
            html_parts.append(body)
        else:
            text_parts.append(body)

    return "\n".join(text_parts).strip(), "\n".join(html_parts).strip(), attachments


def parse_message(msg: Message) -> EmailInput:
    sender_name, sender_email = parseaddr(decode_mime_header(msg.get("From", "")))
    reply_to = parseaddr(msg.get("Reply-To", ""))[1]
    subject = decode_mime_header(msg.get("Subject", ""))
    body, html, attachments = extract_body(msg)
    return EmailInput(
        sender_name=sender_name,
        sender_email=sender_email,
        subject=subject,
        body=body,
        html=html,
        reply_to=reply_to,
        attachments=attachments,
    )


def parse_eml_bytes(raw: bytes) -> EmailInput:
    return parse_message(message_from_bytes(raw))


def parse_eml_file(path: str) -> EmailInput:
    with open(path, "rb") as fh:
        return parse_eml_bytes(fh.read())
