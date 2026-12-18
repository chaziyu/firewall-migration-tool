"""Shared reference findings for preview, CSV rows and workbooks."""
from __future__ import annotations

from collections import Counter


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
