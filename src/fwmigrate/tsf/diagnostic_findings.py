"""Conservative diagnostic evidence extraction from normalized log rows."""

from __future__ import annotations

import re

RULES = [
    ("IPsec", "IKE SA established", r"\bIKE SA:.*\bestablished [1-9]\d*/"),
    ("IPsec", "IPsec SA established", r"\bIPsec SA:.*\bestablished [1-9]\d*/"),
    ("IPsec", "Tunnel reported up", r"\bstatus=up\b"),
    ("IPsec", "Proposal mismatch reported", r"\b(?:no proposal chosen|no matching proposal|NO_PROPOSAL_CHOSEN)\b"),
    ("IPsec", "Selector mismatch reported", r"\b(?:TS_UNACCEPTABLE|traffic selector mismatch|proxy.?id mismatch)\b"),
    ("GlobalProtect", "Portal status connected", r"\bportal status is connected\b"),
    ("GlobalProtect", "Portal status disconnected", r"\bportal status is disconnected\b"),
    ("GlobalProtect", "Portal reported unresponsive", r"\bportal (?:is )?(?:unresponsive|unreachable)\b"),
    ("GlobalProtect", "Proxy agent stopped", r"\bproxy[-_ ]agent[-_ ]stopped\b"),
    ("Traffic", "Explicit policy denial", r"\b(?:Denied by forward policy check|iprope_in_check\(\) check failed)\b"),
    ("Traffic", "Reverse path check failure", r"\breverse path check fail\b"),
    ("Traffic", "Route lookup failure", r"\b(?:no route found|route lookup failed)\b"),
    ("Service", "Certificate verification failure", r"\b(?:certificate verify failed|certificate verification failed)\b"),
    ("Service", "Connection timeout reported", r"\b(?:connection timed out|connection timeout)\b"),
]
COMPILED = [(cat, label, re.compile(pat, re.I)) for cat, label, pat in RULES]


def iter_findings(rows):
    """Yield explicit regex-matched diagnostic observations from normalized rows."""
    for row in rows:
        for category, label, pattern in COMPILED:
            if pattern.search(row["Text"]):
                yield {
                    "Category": category,
                    "Observation": label,
                    "Timestamp": row["Timestamp"],
                    "File": row["File"],
                    "Line": row["Line"],
                    "Evidence": row["Text"][:1000],
                }


def findings(rows: list[dict]) -> list[dict]:
    return list(iter_findings(rows))
