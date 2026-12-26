"""Source-only preparation and generation shared by the two Check Point targets."""
from dataclasses import asdict, replace
from collections import Counter

from .artifact import (
    DEFAULT_ARTIFACT_TTL as ARTIFACT_TTL,
    build_signed_artifact,
    canonical_digest as _digest,
    command_text as _command_text,
    verify_artifact,
    write_artifact_files,
)
from .offline import (
    READY_DISPOSITIONS as _READY,
    validate_planning_scope,
    validate_selection_keys,
    verify_draft_identity,
)


def prepare(analysis, options, source_digest, *, planning_scope, options_type, planner, finding_type, renderer, pair):
    if not isinstance(source_digest, str) or not source_digest:
        raise ValueError("Source identity is required")
    planning_scope = validate_planning_scope(planning_scope)
    try:
        requested = options if isinstance(options, options_type) else options_type(**(options or {}))
    except TypeError as exc:
        raise ValueError("Invalid Check Point target options") from exc
    plan = planner().plan(analysis.config, analysis.derived, requested, planning_scope=planning_scope)
    if any(str(getattr(issue, "severity", "")).casefold() == "error"
           for issue in getattr(getattr(analysis, "validation", None), "issues", ())):
        plan = replace(plan, items=tuple(replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "SOURCE_VALIDATION_ERRORS"))))
                                         for row in plan.items),
                       findings=(*plan.findings, finding_type("SOURCE_VALIDATION_ERRORS", "error",
                           "Check Point source validation errors must be resolved before generation.",
                           source_path="validation", blocking=True)))
    if any(row.blocking for row in plan.findings):
        plan = replace(plan, items=tuple(replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "SOURCE_FINDINGS_BLOCKED"))))
                                         for row in plan.items))
    body = {"envelope_type": pair["pair_id"] + "_draft_v2", **pair,
            "source_digest": source_digest, "planning_scope": planning_scope,
            "requested_options": requested.to_dict(), "options": plan.options,
            "configuration": renderer().describe(plan),
            "decisions": [asdict(row) for row in plan.decisions],
            "findings": [asdict(row) for row in plan.findings]}
    return {"draft": {**body, "digest": _digest(body)}, "_plan": plan, "_inventory": getattr(analysis, "source_objects", ())}


def generate(prepared, source_digest, draft_digest, selected_groups, *, renderer, pair, coverage, inventory=(), allow_empty=False):
    draft, plan = prepared["draft"], prepared["_plan"]
    rows = verify_draft_identity(
        draft,
        pair=pair,
        source_digest=source_digest,
        draft_digest=draft_digest,
    )
    if any(row.blocking for row in plan.findings) and not (allow_empty and selected_groups == []):
        raise ValueError("Blocking source findings must be resolved before generation")
    selected = validate_selection_keys(
        rows,
        selected_groups,
        allow_empty=allow_empty,
        ready_dispositions=_READY,
        blockers_key="blockers",
    )
    rendered = renderer().render(plan, approved_items=selected)
    report = {**rendered.report, "source_digest": source_digest, "draft_digest": draft_digest,
              "planning_scope": draft["planning_scope"], "workflow_mode": "OFFLINE_EXPORT",
              "destination_verified": False, "deployment_available": False, "coverage": coverage(plan, inventory, approved_items=selected,
                  state={row["key"]: row["render_disposition"] for row in rendered.report["items"]}),
              "verification": "Offline export. Destination collisions, hardware compatibility and licensing remain unverified."}
    if draft["planning_scope"] != "full":
        report["plan_status"] = "PARTIAL"
    is_partial = draft["planning_scope"] != "full" or report.get("plan_status") == "PARTIAL"
    return build_signed_artifact(
        pair=pair,
        source_digest=source_digest,
        draft_digest=draft_digest,
        planning_scope=draft["planning_scope"],
        selected_groups=selected_groups,
        commands=rendered.commands,
        report=report,
        is_partial=is_partial,
        ttl_seconds=ARTIFACT_TTL,
        trailing_newline=True,
    )


def verify(artifact, *, pair):
    try:
        return verify_artifact(
            artifact,
            pair=pair,
            envelope_type=pair["pair_id"] + "_artifact_v2",
            trailing_newline=True,
        )
    except ValueError as exc:
        if "envelope type" in str(exc).lower() or "pair metadata" in str(exc).lower():
            raise ValueError("A Check Point offline artifact for this pair is required") from exc
        raise


def command_text(artifact):
    return _command_text(artifact["commands"], trailing_newline=True)


def write(artifact, output, *, pair, filename):
    write_artifact_files(
        artifact,
        output,
        pair=pair,
        filename=filename,
        envelope_type=pair["pair_id"] + "_artifact_v2",
        trailing_newline=True,
        partial_suffix=False,
    )


def generate_all(prepared, source_digest, *, generate_design, renderer, pair, coverage):
    draft = prepared["draft"]
    selected = [row["key"] for row in draft["configuration"]
                if row["render_disposition"] in _READY and not row["blockers"]]
    if selected and not any(row.blocking for row in prepared["_plan"].findings):
        return generate_design(prepared, source_digest, draft["digest"], selected)
    return generate(prepared, source_digest, draft["digest"], [], renderer=renderer, pair=pair,
                    coverage=coverage, inventory=prepared.get("_inventory", ()), allow_empty=True)


def build_coverage(plan, source_inventory=(), *, approved_items, state):
    counts = Counter()
    for row in plan.items:
        if state[row.key] == "BLOCK":
            counts["manual_records"] += 1
        elif row.key not in approved_items:
            counts["unapproved_records"] += 1
        else:
            counts["planned_records"] += 1
    return {
        "source_records": len(source_inventory) if source_inventory else len(plan.items),
        "plan_items": len(plan.items),
        "generated_ordered_layer_branches": sum(row.source_kind == "CPOrderedLayerBranch" for row in plan.items),
        "generated_exclusion_members": sum(row.source_kind == "CPGroupWithExclusionMember" for row in plan.items),
        **{key: counts[key] for key in ("planned_records", "manual_records", "unapproved_records")},
    }
