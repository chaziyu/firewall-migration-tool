"""Bounded cross-source incident observations ordered by displayed source time."""

from fwmigrate.tsf.diagnostic_scan import local_window
from fwmigrate.tsf.log_groups import repeated_events
from fwmigrate.tsf.scan_sources import scan_sources
from fwmigrate.tsf.source_catalog import build_source_catalog


def build_incident_timeline(index, *, categories=None, start="", end="", continuation=None, source=None):
    start, end = local_window(start, end)
    catalog = build_source_catalog(index)
    allowed = {group["category"] for group in catalog}
    if categories is None:
        categories = sorted(allowed)
    if (not isinstance(categories, list) or any(not isinstance(c, str) or c not in allowed for c in categories)
            or len(categories) > len(allowed)):
        raise ValueError("Invalid incident source categories.")
    selected = set(categories)
    sources = [(group["category"], file["path"], file["status"]) for group in catalog
               if group["category"] in selected for file in group["files"]]
    batch, coverage, token, progress = scan_sources(
        index, sources, scope=["timeline", sorted(selected)], start=start, end=end,
        continuation=continuation, source=source, total_rows=1000,
    )
    placed, uncertain = [], []
    for category, row in batch:
        event = {"File": row["File"], "Line": row["Line"], "EndLine": row["EndLine"],
                 "Timestamp": row["Timestamp"], "Category": category, "Text": row["Text"][:1000],
                 "Level hint": row["Level hint"], "Level source": row["Level source"],
                 "Context": row["Context"][:2000], "Clock": row["Clock"],
                 "Clock offset": row.get("Clock offset", "")}
        (placed if event["Clock"] != "Unverified" and event["Timestamp"] else uncertain).append(event)
    order = lambda row: (row["Timestamp"], row["File"], row["Line"], row["EndLine"])
    placed.sort(key=order)
    uncertain.sort(key=order)
    return {"success": True, "events": placed, "uncertain": uncertain,
            "event_count": len(placed), "uncertain_count": len(uncertain),
            "groups": repeated_events(placed), "coverage": coverage, "continuation": token, "progress": progress,
            "catalog_omitted": progress["omitted"] + sum(g["omitted"] for g in catalog if g["category"] in selected),
            "display_limited": bool(token),
            "clock_note": "Source and process local times use their reported wall clocks. Process offsets are shown when present. Ordering across sources is provisional."}
