"""Structured reports over the retained diagnostic scan."""

from fwmigrate.application.errors import ValidationError
from fwmigrate.tsf.diagnostic_findings import iter_findings
from fwmigrate.tsf.scenarios import scenario_fields
from fwmigrate.tsf.tac_report import _text

REPORT_KINDS = ("findings", "events", "groups", "timeline")
MAX_ROWS = 2000


def _row(item, value="", source="", lines="", stamp=""):
    return {"Item": item, "Value": value, "Source": source, "Lines": str(lines), "Source time": stamp}


def _event_value(row):
    if row["Category"] == "Config" and "CLI Command" in row:
        fields = scenario_fields(row, "config")
        return " · ".join(f"{key}: {value}" for key, value in fields.items() if value)
    if row["Category"] == "GlobalProtect" and "CLI Event" in row:
        fields = scenario_fields(row, "globalprotect")
        return " · ".join(f"{key}: {value}" for key, value in fields.items() if value)
    return _text(str(row.get("Text") or "")[:8000])


def diagnostic_sections(rows, kind, customer=""):
    if kind not in REPORT_KINDS:
        raise ValidationError("Unsupported diagnostic report content.")
    if kind == "findings":
        entries = (_row(o["Observation"], _text(o["Evidence"][:8000]), o["File"], o["Line"], o["Timestamp"])
                   for o in iter_findings(rows))
    elif kind == "groups":
        groups = {}
        for row in rows:
            key = (row["File"], row["Category"], _event_value(row))
            stamp = row.get("Timestamp") or ""
            group = groups.setdefault(key, [0, row["Line"], row["Line"], "", ""])
            group[0] += 1
            group[2] = row["Line"]
            if stamp:
                group[3] = min(group[3], stamp) if group[3] else stamp
                group[4] = max(group[4], stamp)
        entries = (_row(category, f"{count} observations · {value}", path, f"{first}-{last}",
                        f"{start} to {end}" if start else "Unknown")
                   for (path, category, value), (count, first, last, start, end) in groups.items())
    else:
        ordered = sorted(rows, key=lambda r: (not bool(r.get("Timestamp")), r.get("Timestamp", ""),
                                               r["File"], r["Line"])) if kind == "timeline" else rows
        entries = (_row(row["Category"], _event_value(row), row["File"],
                        row["Line"], row.get("Timestamp") or "Unknown") for row in ordered)
    title = {"findings": "Diagnostic findings", "events": "Structured events",
             "groups": "Grouped observations", "timeline": "Investigation timeline"}[kind]
    limits = [_row("Scope", f"{len(rows)} filtered retained events. Reports include at most {MAX_ROWS} rows."),
              _row("Masking", "Credential masking is best effort. Review before sharing.")]
    if customer:
        limits.append(_row("Customer", _text(str(customer)[:200])))
    retained = []
    omitted = 0
    for entry in entries:
        if len(retained) < MAX_ROWS:
            retained.append(entry)
        else:
            omitted += 1
    if omitted:
        limits.append(_row("Omitted", str(omitted)))
    return [{"title": title, "rows": retained or [_row("Status", "No matching observations.")]},
            {"title": "Coverage and limits", "rows": limits}]
