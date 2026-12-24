"""Bounded selected LINA ACL evidence. Never retain ACL names, operands or remark text."""
from __future__ import annotations

import re

from .field_coverage import SECRET

_MAX_ROWS = 16384
_HEADER = re.compile(r"access-list\s+(\S{1,256})\s+(?:line\s+[0-9]+\s+)?(remark|advanced|extended|standard)\s+", re.I)
_ID = re.compile(r"(?:^|\s)rule-id\s+([0-9]{1,20})(?=[:\s]|$)", re.I)
_BINDING = re.compile(r"access-group\s+(\S{1,256})\s+(global|(?:in|out)\s+interface\s+([A-Za-z0-9_.:-]{1,128}))", re.I)


def acl_ordinal(identities, name):
    # The lookup lives only during this selected member's extraction.
    if name in identities:
        return identities[name]
    if len(identities) >= _MAX_ROWS:
        return None
    identities[name] = len(identities) + 1
    return identities[name]


def collect_acl_binding(evidence, line, number, identities):
    match = _BINDING.fullmatch(line) if len(line) <= 1024 and not SECRET.search(line) else None
    if not match:
        evidence["binding_unsupported"] = evidence.get("binding_unsupported", 0) + 1
        return
    ordinal = acl_ordinal(identities, match[1])
    rows = evidence.setdefault("bindings", [])
    if ordinal is None or len(rows) >= _MAX_ROWS:
        evidence["binding_truncated"] = evidence.get("binding_truncated", 0) + 1
        return
    scope = match[2].split()[0].lower()
    rows.append({"line": number, "acl_ordinal": ordinal, "scope": scope, "interface": match[3]})


def collect_acl_evidence(evidence, line, number, identities):
    evidence["candidates"] += 1
    if len(line) > 8192 or len(evidence["rows"]) + len(evidence.get("unidentified", ())) >= _MAX_ROWS:
        evidence["truncated"] += 1
        return
    if SECRET.search(line):
        evidence["excluded"] += 1
        return
    header = _HEADER.match(line)
    if not header:
        evidence["unsupported"] += 1
        return
    kind = header[2].lower()
    body = line[header.end():]
    if kind == "remark":
        match = _ID.match(body)
        action = None
    else:
        action = body.split(None, 1)[0].lower() if body else None
        if action not in {"permit", "deny", "trust"}:
            evidence["unsupported"] += 1
            return
        match = _ID.search(body)
    if not match and "rule-id" not in body.lower():
        ordinal = acl_ordinal(identities, header[1])
        if ordinal is None:
            evidence["truncated"] += 1
        else:
            evidence["without_rule_id"] = evidence.get("without_rule_id", 0) + 1
            evidence.setdefault("unidentified", []).append(
                {"line": number, "kind": kind, "action": action, "acl_ordinal": ordinal})
        return
    if not match or _ID.search(body, match.end()):
        evidence["unsupported"] += 1
        return
    ordinal = acl_ordinal(identities, header[1])
    if ordinal is None:
        evidence["truncated"] += 1
        return
    evidence["rows"].append({"line": number, "kind": kind, "action": action, "rule_id": int(match[1]),
                             "acl_ordinal": ordinal})
