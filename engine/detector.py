"""Orchestrates all detectors and produces a single risk verdict."""

from . import addresses, airdrops, domains, impersonation, phishing, recovery
from .models import SEVERITY_WEIGHTS, EmailInput, Finding, ScanResult
from .rules import load_rules

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".vbs", ".ps1",
    ".jar", ".msi", ".iso", ".img", ".lnk", ".hta", ".docm", ".xlsm", ".pptm",
}


def _attachment_findings(email: EmailInput) -> list:
    findings = []
    for name in email.attachments:
        lower = (name or "").lower()
        if any(lower.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
            findings.append(
                Finding(
                    category="phishing",
                    severity="high",
                    title="Dangerous email attachment",
                    detail=(
                        f"'{name}' is an executable or macro-enabled file type. "
                        "Crypto malware is often delivered this way."
                    ),
                    evidence=[name],
                )
            )
    return findings


def _custom_keyword_findings(text: str, rules) -> list:
    findings = []
    text_l = text.lower()
    for category, words in (rules.get("keywords") or {}).items():
        for word in words or []:
            if word and word.lower() in text_l:
                findings.append(
                    Finding(
                        category=category,
                        severity="medium",
                        title=f'Custom keyword matched: "{word}"',
                        detail="Matched a keyword from rules/keywords.json.",
                    )
                )
    return findings


def scan_email(email: EmailInput) -> ScanResult:
    rules = load_rules()
    text = email.body or domains.html_to_text(email.html)
    links = domains.extract_links(email.body, email.html)

    findings = []
    findings += addresses.analyze(text, rules)
    findings += phishing.analyze(email, links, rules)
    findings += impersonation.analyze(email, rules)
    findings += airdrops.analyze(email, rules)
    findings += recovery.analyze(email, rules)
    findings += _attachment_findings(email)
    findings += _custom_keyword_findings(text, rules)

    # Drop exact duplicates (same category/title/detail).
    unique = {}
    for finding in findings:
        key = (finding.category, finding.title, finding.detail)
        unique.setdefault(key, finding)
    findings = list(unique.values())

    score = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings))

    if any(f.severity == "critical" for f in findings):
        verdict = "critical"
    elif score >= 60:
        verdict = "high_risk"
    elif score >= 20:
        verdict = "suspicious"
    else:
        verdict = "safe"

    return ScanResult(
        risk_score=score,
        verdict=verdict,
        findings=findings,
        stats={
            "links": len(links),
            "addresses": len(addresses.extract_addresses(text)),
        },
    )
