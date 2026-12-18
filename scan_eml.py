"""Scan a raw .eml file from the command line.

Usage:
    python scan_eml.py path/to/email.eml
"""

import sys

from engine.detector import scan_email
from engine.eml import parse_eml_file


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python scan_eml.py <email.eml>")
        return 1

    email = parse_eml_file(sys.argv[1])
    result = scan_email(email)

    print(f"From:    {email.sender_name} <{email.sender_email}>")
    print(f"Subject: {email.subject}")
    print(f"Verdict: {result.verdict.upper()} ({result.risk_score}/100)")
    print()

    if not result.findings:
        print("No fraud indicators found.")
        return 0

    for finding in result.findings:
        print(f"- [{finding.severity}] {finding.category}: {finding.title}")
        print(f"    {finding.detail}")
        for evidence in finding.evidence:
            print(f"    evidence: {evidence}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
