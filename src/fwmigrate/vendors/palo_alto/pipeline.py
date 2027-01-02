"""PAN-OS authoritative analysis pipeline orchestrating extraction, relationships, transform, validation, and accounting."""

from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter
from typing import Any

from fwmigrate.source_reporting.metrics import SourceReportMetrics

from .model.config import PANOSConfig
from .relationships import build_relationship_result
from .relationships.models import PANRelationshipResult
from .source_accounting import PANSourceAccounting
from .source_builder import build_panos_config
from .transform import build_transformation_result
from .transform.models import PANTransformationResult
from .validation import validate_panos_config
from .validation.models import PANOSValidationResult
from .xml_loader import load_pan_source


@dataclass(frozen=True, slots=True)
class PaloAltoSourceResult:
    """Immutable PAN-OS analysis state retained across preview, search, export, and conversion."""

    config: PANOSConfig
    relationships: PANRelationshipResult
    transformations: PANTransformationResult
    validation: PANOSValidationResult
    @property
    def accounting(self) -> PANSourceAccounting:
        if self.config.source_accounting is None:
            raise ValueError("PAN-OS source accounting must be built during extraction")
        return self.config.source_accounting


def run_panos_pipeline(source: str, *, metrics: Any = None) -> PaloAltoSourceResult:
    """Execute the complete PAN-OS analysis pipeline from source XML text to immutable result."""
    if metrics is not None and not isinstance(metrics, SourceReportMetrics):
        raise TypeError("metrics must be SourceReportMetrics")
    started_total = perf_counter() if metrics is not None else None

    def timed(stage: str, operation):
        if metrics is None:
            return operation()
        started = perf_counter()
        try:
            return operation()
        finally:
            metrics.add(stage, (perf_counter() - started) * 1000)

    if metrics is not None:
        metrics.set_metadata("input_bytes", len(source.encode("utf-8")))
    config = build_panos_config(source, metrics=metrics)
    relationships = timed("source.relationships", lambda: build_relationship_result(config))
    transformations = timed("source.transform", lambda: build_transformation_result(config))
    validation = timed(
        "source.validate",
        lambda: validate_panos_config(config, relationships, transformations),
    )
    result = PaloAltoSourceResult(
        config=config,
        relationships=relationships,
        transformations=transformations,
        validation=validation,
    )
    if metrics is not None:
        from .model.config import COLLECTION_FIELD_OWNERS, get_panos_collection

        metrics.set_metadata("typed_object_count", sum(
            len(get_panos_collection(config, name))
            for name in set(COLLECTION_FIELD_OWNERS.keys()) - {"nat_rules", "panorama_scopes"}
        ))
        metrics.set_metadata("source_object_count", len(config.source_inventory))
        metrics.set_metadata("validation_issue_count", len(validation.issues))
        metrics.total_duration_ms = (perf_counter() - started_total) * 1000
    return result


__all__ = [
    "PaloAltoSourceResult",
    "build_panos_config",
    "load_pan_source",
    "run_panos_pipeline",
    "validate_panos_config",
]
