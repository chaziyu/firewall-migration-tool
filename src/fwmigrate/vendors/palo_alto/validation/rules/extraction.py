"""Extraction completeness validation rules."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..context import PANValidationContext


def validate_extraction(context: PANValidationContext, collector: PANValidationCollector) -> None:
    for diagnostic in context.config.extraction_issues:
        collector.add(
            "warning",
            "extraction",
            f"{diagnostic.exception_type}: {diagnostic.message}",
            field="typed_extraction",
            code="PAN_EXTRACTION_ISSUE",
            category="extraction",
            scope=diagnostic.scope,
            object_type=diagnostic.domain or "extraction",
            source_name=diagnostic.source_name,
            source_path=diagnostic.source_path,
            evidence=diagnostic.exception_type,
        )
    if not context.config.source_inventory:
        collector.add(
            "warning",
            "source",
            "PAN-OS XML contains no entry records.",
            code="PAN_EMPTY_SOURCE_INVENTORY",
            category="extraction",
        )


__all__ = ["validate_extraction"]
