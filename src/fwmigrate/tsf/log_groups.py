"""Group diagnostic observations without inferring causality."""

from __future__ import annotations

from collections import defaultdict

from .diagnostic_findings import findings


def repeated_events(rows: list[dict]) -> list[dict]:
    """Group equal observed messages, keeping references and source clock bounds."""
    import re

    groups = defaultdict(list)
    for row in rows:
        message = re.sub(r"^\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}\s*", "", row["Text"]).strip()
        groups[(row["Category"], message)].append(row)
    result = []
    for (category, message), events in groups.items():
        if len(events) < 2:
            continue
        stamps = sorted(row["Timestamp"] for row in events if row["Timestamp"])
        result.append({"category": category, "message": message[:500], "count": len(events),
                       "first": stamps[0] if stamps else "", "last": stamps[-1] if stamps else "",
                       "references": [{"File": r["File"], "Line": r["Line"], "EndLine": r.get("EndLine", r["Line"])}
                                      for r in events[:10]]})
    return sorted(result, key=lambda r: (-r["count"], r["category"], r["message"]))[:100]


def summarize(rows: list[dict]) -> list[dict]:
    """Group diagnostic findings by file, category, and observation label."""
    groups: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for event in findings(rows):
        groups[(event["File"], event["Category"], event["Observation"])].append(event)
    result: list[dict] = []
    for (file_name, category, label), events in groups.items():
        stamps = sorted(e["Timestamp"] for e in events if e["Timestamp"])
        result.append({
            "File": file_name,
            "Category": category,
            "Observation": label,
            "Occurrences": len(events),
            "First timestamp": stamps[0] if stamps else "",
            "Last timestamp": stamps[-1] if stamps else "",
            "First line": events[0]["Line"],
            "Last line": events[-1]["Line"],
        })
    return sorted(result, key=lambda x: (-x["Occurrences"], x["File"], x["Observation"]))


def trace_groups(rows: list[dict]) -> list[dict]:
    """Group debug flow lines by source file and trace_id."""
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in rows:
        if row.get("Trace"):
            groups[(row["File"], row["Trace"])].append(row)
    return [
        {
            "File": file_name,
            "Trace": trace,
            "Events": len(events),
            "First line": events[0]["Line"],
            "Last line": events[-1]["Line"],
        }
        for (file_name, trace), events in groups.items()
    ]
