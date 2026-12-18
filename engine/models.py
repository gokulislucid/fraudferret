"""Shared data models for the detection engine."""

from dataclasses import dataclass, field
from typing import List

SEVERITY_WEIGHTS = {"low": 4, "medium": 10, "high": 25, "critical": 40}


@dataclass
class EmailInput:
    """A single email to scan. Populated by the API, the Gmail watcher or the CLI."""

    sender_name: str = ""
    sender_email: str = ""
    subject: str = ""
    body: str = ""
    html: str = ""
    reply_to: str = ""
    attachments: List[str] = field(default_factory=list)


@dataclass
class Finding:
    category: str
    severity: str
    title: str
    detail: str
    evidence: List[str] = field(default_factory=list)

    def to_dict(self):
        return {
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
        }


@dataclass
class ScanResult:
    risk_score: int
    verdict: str
    findings: List[Finding]
    stats: dict = field(default_factory=dict)

    def to_dict(self):
        return {
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "findings": [f.to_dict() for f in self.findings],
            "categories": sorted({f.category for f in self.findings}),
            "stats": self.stats,
        }
