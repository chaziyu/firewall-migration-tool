"""Source-only PAN-OS to FortiGate preparation and generation."""
from dataclasses import asdict, replace
import hashlib
import time
import uuid

from ..design.deterministic import PAIR, READY, build_draft, select_configuration
from ..options import FGMigrationOptions
from ..planner import PaloAltoToFortiGatePlanner
from ..planning.source_findings import classify_validation_findings
from ..planning.source_scope import identity, in_scope, select_source_scope
from ..design.proposals import build_target_proposals
from ..requirements import build_mapping_requirements
from ..rendering.renderer import FGCLIRenderer

ARTIFACT_TTL = 24 * 60 * 60


def prepare_design(analysis, options, source_digest, *, planning_scope="full"):
    try:
        parsed = options if isinstance(options, FGMigrationOptions) else FGMigrationOptions(**(options or {}))
    except TypeError as exc:
        raise ValueError("Invalid PAN-OS to FortiGate options") from exc
    source, derived = analysis.config, analysis.derived
    requested = parsed
    parsed, proposals = build_target_proposals(source, derived, requested, planning_scope=planning_scope)
    scope, _ = select_source_scope(source, parsed)
    if requested.policy_settings:
        rules = {identity(rule, "policy"): rule for rule in source.security_rules if scope and in_scope(rule, scope)}
        for key, fields in requested.policy_settings.items():
            if key not in rules or any(getattr(rules[key], field) is not None for field in fields):
                raise ValueError("Policy choices cannot override explicit source values or select another scope")
    if planning_scope == "full":
        decisions = build_mapping_requirements(source, derived, parsed)
    else:
        from ..planning.source_scope import source_scopes
        decisions = [{"key": "source_scope", "label": "Source device / VSYS", "choices": source_scopes(source), "value": parsed.source_scope},
                     {"key": "vdom", "label": "Target VDOM", "value": parsed.vdom}]
    proposed = {row["key"]: row for row in proposals}
    decisions = [{**row, **({"evidence_source": proposed[row["key"]]["evidence_source"]} if row["key"] in proposed else {})}
                 for row in decisions]
    plan = PaloAltoToFortiGatePlanner().plan(source, derived, parsed, planning_scope=planning_scope)
    scope, _ = select_source_scope(source, parsed)
    findings = classify_validation_findings(analysis.validation.issues, plan.items, scope)
    if findings:
        plan = replace(plan, scoped_findings=tuple(dict.fromkeys((*plan.scoped_findings, *findings))),
                       findings=tuple(dict.fromkeys((*plan.findings, *(f.message for f in findings if f.scope == "GLOBAL_FATAL")))))
    rows = FGCLIRenderer().describe(plan)
    effective = [{**asdict(row), "identity": list(row.identity)} for row in derived.effective_values
                 if row.identity[0] == parsed.source_scope] if planning_scope == "full" else []
    draft = build_draft(plan, rows, parsed, source_digest, planning_scope, decisions, proposals, effective)
    return {"draft": draft, "_plan": plan, "_options": parsed}


def generate_design(prepared, source_digest, draft_digest, selected_groups):
    draft, plan, options = prepared["draft"], prepared["_plan"], prepared["_options"]
    if draft["source_digest"] != source_digest:
        raise ValueError("Source differs from the prepared design")
    selected = select_configuration(draft, draft_digest, selected_groups)
    rendered = FGCLIRenderer().render(plan, options, approved=selected)
    report = {**rendered.report, "source_digest": source_digest, "draft_digest": draft_digest,
              "planning_scope": draft["planning_scope"], "target_proposals": draft["proposals"],
              "effective_values": draft["effective_values"],
              "workflow_mode": "OFFLINE_EXPORT", "destination_verified": False,
              "verification": "Offline FortiOS export. Destination collisions, hardware compatibility and licensing remain unverified."}
    if draft["planning_scope"] != "full":
        report["plan_status"] = "PARTIAL"
    artifact = {"envelope_type": "fg_migration_artifact_v1", **PAIR, "artifact_id": uuid.uuid4().hex,
                "commands": list(rendered.commands), "command_count": len(rendered.commands),
                "command_sha256": report["command_sha256"], "report": report,
                "expires_at": time.time() + ARTIFACT_TTL}
    verify_export_artifact(artifact)
    return artifact


def verify_export_artifact(artifact):
    if not isinstance(artifact, dict) or artifact.get("envelope_type") != "fg_migration_artifact_v1" or any(artifact.get(k) != v for k, v in PAIR.items()):
        raise ValueError("A PAN-OS to FortiGate artifact is required")
    if type(artifact.get("expires_at")) not in {int, float} or not time.time() < artifact["expires_at"]:
        raise ValueError("Migration artifact has expired")
    commands, report = artifact.get("commands"), artifact.get("report")
    if not isinstance(commands, list) or any(not isinstance(line, str) for line in commands) or not isinstance(report, dict):
        raise ValueError("Invalid artifact commands")
    actual = hashlib.sha256("\n".join(commands).encode()).hexdigest()
    if (artifact.get("command_count") != len(commands) or artifact.get("command_sha256") != actual
            or report.get("command_sha256") != actual or report.get("source_vendor") != "palo_alto"
            or report.get("target_vendor") != "fortigate" or not report.get("source_digest")):
        raise ValueError("Artifact command count, source or digest does not match")
    return artifact


def write_files(artifact, output):
    from ..models import FGRenderedMigration
    verify_export_artifact(artifact)
    FGCLIRenderer().write_files(FGRenderedMigration(tuple(artifact["commands"]), artifact["report"]), output)


def generate_all_ready(prepared, source_digest):
    """CLI export selects all ready rows, with the same dependency checks."""
    selected = [row["key"] for row in prepared["draft"]["configuration"]
                if row["render_disposition"] in READY and not row["blocking_reasons"]]
    if selected:
        return generate_design(prepared, source_digest, prepared["draft"]["digest"], selected)
    rendered = FGCLIRenderer().render(prepared["_plan"], prepared["_options"], approved=set())
    report = {**rendered.report, "source_digest": source_digest, "workflow_mode": "OFFLINE_EXPORT",
              "destination_verified": False, "verification": "No executable FortiOS configuration."}
    return {"envelope_type": "fg_migration_artifact_v1", **PAIR, "artifact_id": uuid.uuid4().hex,
            "commands": [], "command_count": 0, "command_sha256": report["command_sha256"],
            "report": report, "expires_at": time.time() + ARTIFACT_TTL}
