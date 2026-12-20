"""Bounded, non-source workspace context for the shared AI assistant.

Only explicit enum, boolean and count fields cross this boundary. Client metadata
is advisory, never authoritative device evidence or a source-cache authorization.
"""
from __future__ import annotations

import hashlib
import json
import re

VENDORS = frozenset({"fortigate", "palo_alto", "cisco_asa", "juniper_srx", "checkpoint", "cisco_ftd", "firewall"})
STAGES = frozenset({"setup", "running", "done", "failed", "idle", "preparing", "matching", "converting"})
SCHEMAS = {
    "general": {},
    "collect": {"vendor": VENDORS, "stage": STAGES, "operation": {"none", "test", "discover", "collect"},
                "management_mode": {"fmc", "fdm"}, "discovered_devices": int},
    "migration": {"vendor": VENDORS, "target_vendor": VENDORS, "stage": STAGES,
                  "ready": int, "blocked": int, "manual": int, "converted": int, "excluded": int,
                  "commands": int, "conversion_status": {"READY", "PARTIAL", "NO_CHANGES"}},
    "sanitize": {"vendor": VENDORS, "stage": STAGES, "mode": {"secrets_only", "full_anonymize"},
                 "parser_valid": bool, "secrets": int, "certificates": int, "public_ips": int,
                 "device_domain_ids": int, "comments_keywords": int, "warnings": int},
    "portable_cli": {"vendor": VENDORS, "stage": STAGES, "secret_mode": {"comment_todo", "omit", "redact_marker"},
                     "categories": int, "entries": int, "total_lines": int, "guarded_secrets": int,
                     "warnings": int, "vdom_count": int, "interface_count": int},
}
BUDGETS = {"general": 0, "collect": 4000, "migration": 20000, "sanitize": 5000, "portable_cli": 12000}
MODE_GUIDANCE = {
    "general": "Provide general firewall engineering guidance. No device evidence is available.",
    "collect": "Explain collection stages and troubleshooting checks. A collection failure does not establish a device failure. Never request credentials.",
    "migration": ("Explain conversion coverage, mapping choices and target validation from the permitted summary. "
                  "Offer troubleshooting and validation steps, not approved configuration or equivalence claims. "
                  "Do not infer rule contents from counts, request raw configurations or credentials, "
                  "or suggest bypassing blocked dependencies. The deterministic planner and engineer approval remain authoritative."),
    "sanitize": "Explain redaction counts and parser validation. Neither proves confidentiality. Never request the original configuration or reversible map.",
    "portable_cli": "Explain guarded secrets, category selection and dependency or compatibility checks. Generation does not establish target compatibility.",
}

def workspace_identity(mode: object, revision: object) -> str:
    if not isinstance(mode, str) or mode not in SCHEMAS:
        raise ValueError("Unsupported AI workspace mode.")
    if not isinstance(revision, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", revision):
        raise ValueError("Invalid AI context revision.")
    return hashlib.sha256(json.dumps(["workspace", mode, revision]).encode()).hexdigest()


def workspace_summary(mode: str, context: object) -> str:
    schema = SCHEMAS.get(mode)
    if schema is None or not isinstance(context, dict) or len(context) > len(schema):
        raise ValueError("Invalid AI workspace context.")
    safe = {}
    for key, value in context.items():
        if key not in schema:
            raise ValueError("Unexpected AI context field.")
        if value is None:
            continue
        rule = schema[key]
        if rule is int:
            valid = type(value) is int and 0 <= value <= 100_000_000
        elif rule is bool:
            valid = type(value) is bool
        else:
            valid = isinstance(value, str) and value in rule
        if not valid:
            raise ValueError("Invalid AI context value.")
        safe[key] = value
    if not safe:
        return "No result metadata is available."
    return ("Client-reported workspace metadata (not verified device evidence):\n" +
            json.dumps(safe, sort_keys=True, ensure_ascii=True))[:BUDGETS[mode]]
