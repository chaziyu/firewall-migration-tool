"""Source-only preparation and generation shared by the two Check Point targets."""
from dataclasses import asdict, replace
from collections import Counter
import hashlib
import hmac
import json
import math
from pathlib import Path
import secrets
import time
import uuid


_ARTIFACT_KEY = secrets.token_bytes(32)
ARTIFACT_TTL = 1200
_READY = frozenset({"CREATE", "CONFIGURE"})


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def prepare(analysis, options, source_digest, *, planning_scope, options_type, planner, finding_type, renderer, pair):
    if not isinstance(source_digest, str) or not source_digest:
        raise ValueError("Source identity is required")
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
    body = {key: value for key, value in draft.items() if key != "digest"}
    if (draft.get("envelope_type") != pair["pair_id"] + "_draft_v2"
            or any(draft.get(key) != value for key, value in pair.items())
            or draft.get("source_digest") != source_digest or draft.get("digest") != _digest(body)
            or draft_digest != draft.get("digest")):
        raise ValueError("Source or draft changed; prepare the current design again")
    if any(row.blocking for row in plan.findings) and not (allow_empty and selected_groups == []):
        raise ValueError("Blocking source findings must be resolved before generation")
    rows = {row["key"]: row for row in draft["configuration"]}
    if (len(rows) != len(draft["configuration"]) or not isinstance(selected_groups, list)
            or (not selected_groups and not allow_empty) or any(not isinstance(key, str) for key in selected_groups)
            or len(set(selected_groups)) != len(selected_groups)):
        raise ValueError("Select unique current configuration items")
    selected = set(selected_groups)
    if any(key not in rows or rows[key]["render_disposition"] not in _READY or rows[key]["blockers"]
           or not set(rows[key]["dependencies"]) <= selected for key in selected):
        raise ValueError("Select ready items and all their dependencies")
    rendered = renderer().render(plan, approved_items=selected)
    report = {**rendered.report, "source_digest": source_digest, "draft_digest": draft_digest,
              "planning_scope": draft["planning_scope"], "workflow_mode": "OFFLINE_EXPORT",
              "destination_verified": False, "deployment_available": False, "coverage": coverage(plan, inventory, approved_items=selected,
                  state={row["key"]: row["render_disposition"] for row in rendered.report["items"]}),
              "verification": "Offline export. Destination collisions, hardware compatibility and licensing remain unverified."}
    if draft["planning_scope"] != "full":
        report["plan_status"] = "PARTIAL"
    artifact = {"envelope_type": pair["pair_id"] + "_artifact_v2", **pair, "artifact_id": uuid.uuid4().hex,
                "commands": list(rendered.commands), "command_count": rendered.command_count,
                "command_sha256": rendered.command_sha256, "source_digest": source_digest, "deployment_available": False,
                "draft_digest": draft_digest, "expires_at": time.time() + ARTIFACT_TTL, "report": report}
    artifact["signature"] = _sign(artifact)
    verify(artifact, pair=pair)
    return artifact


def _sign(artifact):
    return hmac.new(_ARTIFACT_KEY, _digest(artifact).encode("ascii"), hashlib.sha256).hexdigest()


def verify(artifact, *, pair):
    if (not isinstance(artifact, dict) or artifact.get("envelope_type") != pair["pair_id"] + "_artifact_v2"
            or any(artifact.get(key) != value for key, value in pair.items())):
        raise ValueError("A Check Point offline artifact for this pair is required")
    signature = artifact.get("signature")
    body = {key: value for key, value in artifact.items() if key != "signature"}
    if not isinstance(signature, str) or not hmac.compare_digest(signature, _sign(body)):
        raise ValueError("Artifact signature is invalid")
    expiry = artifact.get("expires_at")
    commands, report = artifact.get("commands"), artifact.get("report")
    if (type(expiry) not in {int, float} or not math.isfinite(expiry) or time.time() >= expiry
            or not isinstance(commands, list) or any(not isinstance(line, str) for line in commands)
            or not isinstance(report, dict) or artifact.get("deployment_available") is not False or not artifact.get("source_digest")
            or report.get("source_digest") != artifact["source_digest"]
            or report.get("draft_digest") != artifact.get("draft_digest")
            or any(report.get(key) != value for key, value in pair.items())):
        raise ValueError("Artifact source or expiry is invalid")
    digest = hashlib.sha256(command_text(artifact).encode()).hexdigest()
    if artifact.get("command_count") != len(commands) or artifact.get("command_sha256") != digest or report.get("command_sha256") != digest:
        raise ValueError("Artifact command digest is invalid")
    return artifact


def command_text(artifact):
    return "\n".join(artifact["commands"]) + ("\n" if artifact["commands"] else "")


def write(artifact, output, *, pair, filename):
    verify(artifact, pair=pair)
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / filename).write_bytes(command_text(artifact).encode())
    (folder / "migration_report.json").write_text(json.dumps(artifact["report"], ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")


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
