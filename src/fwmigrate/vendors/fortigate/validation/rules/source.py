from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationIssue, ValidationSeverity, make_finding
from ...extraction.coverage import build_typed_source_inventory, build_typed_source_identity_index



def validate_source_identity(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    typed_inventory = build_typed_source_inventory(config)
    for identity, candidates in build_typed_source_identity_index(typed_inventory).items():
        if len(candidates) > 1:
            issues.append(make_finding(FindingCode.SOURCE_IDENTITY, ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="source_identity",
                vdom=identity.scope.vdom, object_name=identity.object_name,
                field=identity.source_path,
                message="Multiple typed objects share this source identity; coverage is unverified.",
            ), evidence=ValidationEvidence(source_identity=identity, source_scope=identity.scope)))
    for source_path, objects in typed_inventory.items():
        for position, item in enumerate(objects):
            for key in getattr(item.model, "raw_extra", {}):
                if key.startswith("unparsed_"):
                    issues.append(make_finding(FindingCode.SOURCE_MALFORMED, ValidationIssue(
                        severity=ValidationSeverity.WARNING, domain="source_value",
                        vdom=item.identity.scope.vdom,
                        object_name=item.identity.object_name, field=key.removeprefix("unparsed_"),
                        message=f"Malformed primitive source value in {source_path}; complete evidence is retained in Source Inventory and raw_extra.",
                    ), evidence=ValidationEvidence(source_identity=item.identity, source_scope=item.identity.scope, source_occurrence=position)))
