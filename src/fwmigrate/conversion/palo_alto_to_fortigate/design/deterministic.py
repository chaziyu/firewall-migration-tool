"""Source-only draft identity and explicit configuration selection."""
from graphlib import CycleError, TopologicalSorter

from ..models import digest

PAIR = {"source_vendor": "palo_alto", "target_vendor": "fortigate"}
DRAFT_TYPE = "palo_alto_to_fortigate_draft_v2"
READY = frozenset({"CREATE", "CONFIGURE", "REUSE"})


def build_draft(plan, rows, options, source_digest, planning_scope, decisions, proposals, effective_values):
    body = {
        "envelope_type": DRAFT_TYPE, **PAIR, "source_digest": source_digest,
        "planning_scope": planning_scope, "options_digest": digest(options.to_dict()),
        "configuration": rows, "decisions": decisions, "proposals": proposals, "effective_values": effective_values,
        "findings": list(plan.findings),
        "scoped_findings": [finding.to_dict() for finding in plan.scoped_findings],
    }
    return {**body, "digest": digest(body)}


def select_configuration(draft, draft_digest, selected):
    body = {key: value for key, value in draft.items() if key != "digest"}
    if (draft.get("envelope_type") != DRAFT_TYPE or any(draft.get(k) != v for k, v in PAIR.items())
            or draft.get("digest") != digest(body) or draft_digest != draft["digest"]):
        raise ValueError("Draft changed; prepare the current design again")
    rows = {row["key"]: row for row in draft["configuration"]}
    if (not isinstance(selected, list) or not selected or any(not isinstance(key, str) for key in selected)
            or len(set(selected)) != len(selected) or len(rows) != len(draft["configuration"])):
        raise ValueError("Select unique current configuration items")
    chosen = set(selected)
    try:
        tuple(TopologicalSorter({key: row["dependencies"] for key, row in rows.items()}).static_order())
    except CycleError as exc:
        raise ValueError("Invalid configuration dependencies") from exc
    for key in chosen:
        row = rows.get(key)
        if (row is None or row["render_disposition"] not in READY or row["blocking_reasons"]
                or any(parent not in chosen for parent in row["dependencies"])):
            raise ValueError("Select only ready items and all their dependencies")
    return chosen
