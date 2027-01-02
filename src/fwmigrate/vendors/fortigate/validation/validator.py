from __future__ import annotations

from ..derived import DerivedViews
from ..extraction.result import ExtractionResult
from ..model.config import FortiGateConfig
from .models import ValidationFinding, ValidationResult
from .context import ValidationContext
from .registry import run_rules


def validate_config(config: FortiGateConfig, *, derived: DerivedViews,
                    source_metadata: object | None = None,
                    extracted: ExtractionResult | None = None) -> ValidationResult:
    """Validate source and derived evidence without modifying either."""
    context = ValidationContext.prepare(
        config,
        derived=derived,
        source_metadata=source_metadata,
        extracted=extracted,
    )
    return _build_validation_result(run_rules(context))


def _build_validation_result(findings: list[ValidationFinding]) -> ValidationResult:
    retained = []
    seen = set()
    for finding in findings:
        evidence = finding.evidence
        # Only deduplicate proven occurrences. Unidentified emissions remain distinct.
        if evidence.source_identity is not None and evidence.source_occurrence is not None:
            key = (finding.code, evidence.source_identity, evidence.source_occurrence,
                   finding.field, evidence.upstream_code, evidence.resolution, finding.message)
            if key in seen:
                continue
            seen.add(key)
        retained.append(finding)
    return ValidationResult(findings=tuple(retained))
