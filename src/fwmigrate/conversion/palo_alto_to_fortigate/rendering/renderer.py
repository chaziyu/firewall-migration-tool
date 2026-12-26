"""Render exactly the approved, dependency-satisfied FortiOS configuration."""
from collections import Counter
import hashlib
import json
from pathlib import Path

from ..models import FGRenderedMigration
from ..options import safe_text
from ..plan_dependencies import ordered_items
from ..planning.source_findings import NON_BLOCKING_SCOPES
from ..validation import validate_plan


def _coverage_status(item, disposition):
    if item.family == "inactive_nat":
        return "INACTIVE"
    if item.family == "manual":
        return "MANUAL"
    if disposition == "REUSE":
        return "REUSED"
    if disposition in {"CREATE", "CONFIGURE"}:
        return "CONVERTED"
    return "BLOCKED"


def quoted(value):
    safe_text(value, limit=4096, allow_empty=True)
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


class FGCLIRenderer:
    def describe(self, plan):
        blockers = validate_plan(plan)
        try:
            ordered = ordered_items(plan)
        except ValueError:
            ordered = plan.items
            blockers = {i.key: (*blockers[i.key], "Invalid dependency graph.") for i in ordered}
        return [{**item.to_dict(), "render_disposition": "BLOCK" if blockers[item.key] else item.disposition,
                 "coverage_status": _coverage_status(item, "BLOCK" if blockers[item.key] else item.disposition),
                 "blocking_reasons": list(blockers[item.key])} for item in ordered]

    def render(self, plan, options, *, approved=None):
        blockers = validate_plan(plan, approved=approved)
        commands, rows = [], []
        # Cyclic or missing dependencies never produce commands, including independent siblings.
        try:
            ordered = ordered_items(plan)
        except ValueError:
            ordered = plan.items
            blockers = {i.key: (*blockers[i.key], "Invalid dependency graph.") for i in ordered}
        for item in ordered:
            reasons = blockers[item.key]
            disposition = "BLOCK" if reasons else item.disposition
            rows.append({**item.to_dict(), "render_disposition": disposition, "coverage_status": _coverage_status(item, disposition),
                         "blocking_reasons": list(reasons), "approved": approved is None or item.key in approved})
            if disposition not in {"CREATE", "CONFIGURE"}:
                continue
            multi = options.profile.get("vdom_mode") == "multi"
            if multi:
                commands.extend(("config global",) if item.global_scope else ("config vdom", "edit " + quoted(item.target_vdom)))
            commands.extend(("config " + item.section, "edit " + quoted(item.target_name)))
            for key, values in item.settings:
                if not values:
                    raise ValueError("Empty target setting cannot be rendered")
                commands.append("set " + key + " " + " ".join(quoted(value) for value in values))
            commands.extend(("next", "end"))
            if multi:
                commands.extend(("end",) if item.global_scope else ("next", "end"))
        counts = Counter(row["render_disposition"] for row in rows)
        coverage_counts = Counter(row["coverage_status"] for row in rows)
        scoped_findings = getattr(plan, "scoped_findings", ())
        has_blocking_findings = bool(plan.findings) or any(f.scope not in NON_BLOCKING_SCOPES for f in scoped_findings)
        status = "PARTIAL" if counts["BLOCK"] or has_blocking_findings else "READY" if commands else "READY_NO_CHANGES"
        text = "\n".join(commands)
        report = {"source_vendor": "palo_alto", "target_vendor": "fortigate", "plan_status": status,
                  "items": rows, "findings": list(plan.findings), "scoped_findings": [f.to_dict() for f in scoped_findings],
                  "render_summary": dict(counts), "coverage_summary": dict(coverage_counts),
                  "command_count": len(commands), "command_count_unit": "CLI lines", "command_sha256": hashlib.sha256(text.encode()).hexdigest(),
                  "deployment_eligibility": {"eligible": False, "reason": "FortiGate export only; live application is not implemented."}}
        return FGRenderedMigration(tuple(commands), report)

    def write_files(self, rendered, output):
        folder = Path(output)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "fortigate_config.conf").write_bytes(rendered.text.encode("utf-8"))
        (folder / "migration_report.json").write_text(json.dumps(rendered.report, indent=2), encoding="utf-8")
