"""Source-only draft identity and explicit configuration selection."""
from graphlib import CycleError, TopologicalSorter

from ...offline import validate_selection_keys, verify_draft_identity
from ..models import digest

PAIR = {"pair_id": "palo_alto_to_fortigate", "source_vendor": "palo_alto", "target_vendor": "fortigate", "target_version": "7.4.6"}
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
    rows = verify_draft_identity(
        draft,
        pair=PAIR,
        source_digest=draft.get("source_digest") or "",
        draft_digest=draft_digest,
        envelope_type=DRAFT_TYPE,
    )
    try:
        tuple(TopologicalSorter({key: row["dependencies"] for key, row in rows.items()}).static_order())
    except CycleError as exc:
        raise ValueError("Invalid configuration dependencies") from exc
    return validate_selection_keys(
        rows,
        selected,
        ready_dispositions=READY,
        blockers_key="blocking_reasons",
    )
