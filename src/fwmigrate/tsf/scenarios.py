"""Bounded, source-based GlobalProtect and configuration investigations."""

from pathlib import PurePosixPath
from datetime import datetime, timedelta

from fwmigrate.tsf.diagnostic_scan import local_window
from fwmigrate.tsf.scan_sources import scan_sources

_FILES = {"globalprotect": "show_log_globalprotect.txt", "config": "show_log_config.txt"}
_FILTERS = {"globalprotect": ("status", "event", "gateway", "user"),
            "config": ("admin", "command", "result", "client")}
_COMMANDS = {"add", "clone", "commit", "delete", "edit", "move", "rename", "set"}
# Other documented CLI roots may appear in a configuration log. Keep only the
# operation name and flag it for review. Never return its arguments.
_OTHER_OPERATIONS = {"request", "show", "load", "save", "validate", "revert", "override", "commit-all"}


def _related_observations(rows):
    """Pair nearby observations using explicit identifiers without claiming a session."""
    previous, seen, related = {}, set(), []
    for row in rows:
        fields = row["fields"]
        user = fields.get("user", "")
        if not user or not row["Timestamp"]:
            continue
        stamp = datetime.fromisoformat(row["Timestamp"])
        for label in ("gateway", "host"):
            value = fields.get(label, "")
            if not value:
                continue
            key = (row["File"], user.casefold(), label, value.casefold())
            prior = previous.get(key)
            if prior and timedelta(0) <= stamp - prior[0] <= timedelta(minutes=5):
                ref = (row["File"], prior[1], row["Line"])
                if ref not in seen:
                    seen.add(ref)
                    related.append({"basis": ["user", label], "references": [
                        {"File": row["File"], "Line": prior[1]}, {"File": row["File"], "Line": row["Line"]}]})
            previous[key] = (stamp, row["Line"])
    return related


def scenario_fields(row, kind):
    fields = {key: row.get("CLI " + key.title(), "") for key in _FILTERS[kind]}
    if kind == "globalprotect":
        fields["user"] = row.get("CLI Source User") or row.get("CLI User", "")
        fields["gateway"] = row.get("CLI Gateway") or row.get("CLI Portal/Gateway", "")
        fields["session_id"] = row.get("CLI Session ID", "")
        fields["explicit_gateway"] = row.get("CLI Gateway", "")
        for key, column in (("host", "Host Name"), ("public_ipv4", "Public IPv4"),
                            ("public_ipv6", "Public IPv6"), ("auth_method", "Auth Method"), ("error", "Error")):
            fields[key] = row.get("CLI " + column, "")
    else:
        command = fields["command"].split()
        operation = command[0].lower() if command else ""
        fields["command"] = operation if operation in _COMMANDS | _OTHER_OPERATIONS else (
            "Unsupported operation" if operation else "")
        fields["operation_status"] = "Supported" if operation in _COMMANDS else (
            "Unsupported" if operation else "")
        fields["path"] = row.get("CLI Configuration Path") or row.get("CLI Path", "")
    return fields


def investigate_scenario(index, *, kind, filters=None, start="", end="", continuation=None, source=None):
    if not isinstance(kind, str) or kind not in _FILES or (filters is not None and not isinstance(filters, dict)):
        raise ValueError("Invalid investigation type or filters.")
    filters = filters or {}
    if any(key not in _FILTERS[kind] or not isinstance(value, str) or len(value) > 120
           for key, value in filters.items()):
        raise ValueError("Invalid investigation filters.")
    start, end = local_window(start, end)
    sources = [(kind, entry.rel_path, "Unsupported" if not getattr(entry, "is_text", True) else "Unscanned")
               for entry in sorted(index.file_index.values(), key=lambda entry: entry.rel_path)
               if PurePosixPath(entry.rel_path).name.lower() == _FILES[kind]]
    def matches(row):
        fields = scenario_fields(row, kind)
        return all(value.casefold() in fields.get(key, "").casefold()
                   for key, value in filters.items() if value)

    batch, coverage, token, progress = scan_sources(
        index, sources, scope=["scenario", kind, filters], start=start, end=end,
        continuation=continuation, source=source, analysis=True, total_bytes=4 * 1024 * 1024,
        total_rows=2000, row_filter=matches, filter_key=[kind, filters],
    )
    observations, uncertain = [], []
    for _, row in batch:
        path = row["File"]
        fields = scenario_fields(row, kind)
        text = row["Text"][:4000] if kind == "globalprotect" else " · ".join(
            f"{key}: {value or 'Unknown'}" for key, value in fields.items())
        target = observations if row["Timestamp"] else uncertain
        target.append({"File": path, "Line": row["Line"], "EndLine": row["EndLine"],
                       "Timestamp": row["Timestamp"], "Text": text, "Context": text,
                       "Level hint": "unknown", "Level source": "unknown", "fields": fields})
    observations.sort(key=lambda row: (row["Timestamp"] or "9999", row["File"], row["Line"]))
    groups, failures, failure_gateways = {}, {}, {}
    if kind == "globalprotect":
        for row in observations:
            fields = row["fields"]
            identity = (row["File"], fields["user"], fields["explicit_gateway"], fields["session_id"])
            if all(identity):
                groups.setdefault(identity, []).append({"File": row["File"], "Line": row["Line"]})
            if fields["status"].casefold() in {"failure", "failed"}:
                event = fields["event"] or "Unknown event"
                failures[event] = failures.get(event, 0) + 1
                gateway = fields["gateway"] or "Unknown gateway"
                failure_gateways[gateway] = failure_gateways.get(gateway, 0) + 1
    return {"success": True, "observations": observations, "uncertain": uncertain, "coverage": coverage,
            "omitted_sources": progress["omitted"], "continuation": token, "progress": progress,
            "groups": [{"identity": list(key), "references": refs} for key, refs in groups.items() if len(refs) > 1],
            "related": _related_observations(observations) if kind == "globalprotect" else [],
            "failures": [{"event": event, "count": count} for event, count in sorted(failures.items())],
            "failure_gateways": [{"gateway": gateway, "count": count}
                                 for gateway, count in sorted(failure_gateways.items())],
            "note": "Source-local times may differ. Related observations do not establish causation."}
