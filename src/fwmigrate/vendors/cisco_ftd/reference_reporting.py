"""Shared reference findings for preview, CSV rows and workbooks."""
from __future__ import annotations

from collections import Counter

_ADVANCED_INSPECTION_FIELDS = frozenset({
    "advanced.intrusionDefaults.ipsPolicy", "advanced.intrusionDefaults.varset",
})


def policy_default_references(derived):
    """Project scoped advanced inspection references without merging rule defaults."""
    rows = {}
    for edge in getattr(derived, "resolved_references", ()):
        if edge.get("field") not in _ADVANCED_INSPECTION_FIELDS:
            continue
        key = (edge.get("source_context"), edge.get("domain_id"), edge.get("device_id"), edge.get("owner_id"))
        rows.setdefault(key, []).append({
            "field": edge["field"], "target_id": edge.get("target_id"),
            "target_name": edge.get("target_name") if edge.get("target_name_explicit") else None,
            "status": "RESOLVED",
        })
    for issue in getattr(derived, "unresolved_references", ()):
        if issue.field not in _ADVANCED_INSPECTION_FIELDS:
            continue
        key = (issue.source_context, issue.domain_id, issue.device_id, issue.owner_id)
        rows.setdefault(key, []).append({
            "field": issue.field, "target_id": issue.reference_id, "target_name": None, "status": issue.status,
        })
    return rows


def policy_parent_names(derived):
    """Return explicitly resolved parent names keyed by the owning policy scope."""
    names = {}
    ambiguous = set()
    for edge in getattr(derived, "resolved_references", ()):
        if edge.get("field") != "base_policy" or not edge.get("target_name_explicit"):
            continue
        key = (edge.get("source_context"), edge.get("domain_id"), edge.get("device_id"), edge.get("owner_id"))
        name = edge.get("target_name")
        if not key[3] or not name:
            continue
        if key in names and names[key] != name:
            ambiguous.add(key)
        names[key] = name
    for issue in getattr(derived, "unresolved_references", ()):
        if issue.field == "base_policy":
            ambiguous.add((issue.source_context, issue.domain_id, issue.device_id, issue.owner_id))
    return {key: name for key, name in names.items() if key not in ambiguous}

def reference_accounting(derived):
    counts = Counter()
    for item in derived.resolved_references:
        counts[(item.get("source_plane") or "unknown", item.get("field") or "unknown", "RESOLVED")] += 1
    for item in derived.unresolved_references:
        counts[(item.source_plane, item.field, item.status)] += 1
    return [{"source_plane": plane, "field": field, "status": status, "count": count}
            for (plane, field, status), count in sorted(counts.items())]


def reference_findings(issues):
    for issue in issues:
        label = {
            "UNRESOLVED": "Missing from source",
            "AMBIGUOUS": "Ambiguous reference",
            "UNSUPPORTED_FORMAT": "Unsupported format",
            "OUT_OF_SCOPE": "Outside scope",
            "WRONG_KIND": "Wrong object type",
        }.get(issue.status, issue.status)
        if issue.status == "OUT_OF_SCOPE" and issue.reason == "outside-device-scope":
            label = "Outside device scope"
        yield {
            **issue.__dict__,
            "source_kind": issue.source_plane, "source_name": issue.owner,
            "source_id": issue.owner_id, "source_field": issue.field,
            "expected_kinds": list(issue.expected_kinds),
            "resolution_status": issue.status, "resolution_label": label,
            "resolution_reason": (
                "Target not found in the available source. The backup may be incomplete."
                if issue.status == "UNRESOLVED" and issue.source_plane.startswith("fmc-backup")
                else "The referenced definition uses unsupported FQDN syntax."
                if any(item.get("reason") == "unsupported_fqdn_grammar"
                       for item in (issue.source_evidence or {}).get("unavailable_definitions", []))
                else issue.reason),
            "scope": issue.domain_id or issue.device_id or issue.scope,
        }
