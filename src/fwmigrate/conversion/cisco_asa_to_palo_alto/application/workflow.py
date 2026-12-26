"""Application workflow service for Cisco ASA -> Palo Alto PAN-OS 11.1."""

from __future__ import annotations

import json
from typing import Any

from ..converter import convert
from ..options import ASAPAMigrationOptions
from ..reporting.migration_report import build_decisions_document


def run_migration_pipeline(
    analysis: Any,
    options: ASAPAMigrationOptions | dict[str, Any] | None = None,
    *,
    target: Any | None = None,
    target_digest: str | None = None,
):
    return convert(analysis, options, target_snapshot=target, target_digest=target_digest)


def build_review(
    analysis: Any,
    options: ASAPAMigrationOptions | dict[str, Any] | None,
    source_digest: str,
    *,
    target: Any | None = None,
    target_digest: str | None = None,
    _prepared_result=None,
) -> dict[str, Any]:
    result = _prepared_result if _prepared_result is not None else convert(analysis, options, target_snapshot=target, target_digest=target_digest)
    return {
        "source_digest": source_digest,
        "target_digest": target_digest,
        "plan": result.plan.to_dict(),
        "report": result.migration_report,
        "decisions": build_decisions_document(result.plan),
        "coverage": result.coverage_report,
        "validation": result.validation_report,
        "manifest": result.deployment_manifest,
        "candidate_commands": list(result.candidate_commands),
        "deployable_commands": list(result.deployable_commands),
        "deployment_ready": result.plan.deployment_ready,
    }


def build_bundle_files(result: Any, *, source_digest: str) -> dict[str, bytes]:
    plan = result.plan
    files: dict[str, bytes] = {
        "candidate_config.set": result.candidate_text.encode("utf-8"),
        "migration_plan.json": json.dumps(plan.to_dict(), indent=2).encode("utf-8"),
        "migration_report.json": json.dumps({**result.migration_report, "source_digest": source_digest}, indent=2).encode("utf-8"),
        "migration_decisions.json": json.dumps(build_decisions_document(plan), indent=2).encode("utf-8"),
        "validation_report.json": json.dumps(result.validation_report, indent=2).encode("utf-8"),
        "object_mapping.json": json.dumps(dict(plan.object_mapping), indent=2).encode("utf-8"),
        "coverage_report.json": json.dumps(result.coverage_report, indent=2).encode("utf-8"),
        "target_requirements.json": json.dumps(plan.target_requirements, indent=2).encode("utf-8"),
        "deployment_manifest.json": json.dumps(result.deployment_manifest, indent=2).encode("utf-8"),
    }
    if result.deployable_text is not None:
        files["deployable_config.set"] = result.deployable_text.encode("utf-8")
    return files
