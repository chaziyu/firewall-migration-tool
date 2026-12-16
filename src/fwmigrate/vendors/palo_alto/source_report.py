"""PAN-OS vendor-native source reporting boundary."""

from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter
from typing import Any

from fwmigrate.source_reporting.options import ExcelExportProfile
from fwmigrate.source_reporting.metrics import SourceReportMetrics

from .native import build_derived_views, validate_panos_config
from .source_builder import build_panos_config
from .model.source import PANOSConfig
from .source_model import PANOSDerivedViews
from .validation.models import PANOSValidationResult
from .source_accounting import PANSourceAccounting, build_source_accounting


@dataclass(frozen=True)
class PaloAltoSourceResult:
    config: PANOSConfig
    derived: PANOSDerivedViews
    validation: PANOSValidationResult
    accounting: PANSourceAccounting | None = None

    def __post_init__(self):
        if self.accounting is None:
            object.__setattr__(self, "accounting", build_source_accounting(self.config, self.derived))


class PaloAltoSourceReporter:
    vendor_id = "palo_alto"
    display_name = "Palo Alto Networks (PAN-OS / Panorama)"
    supported_extensions = (".xml",)

    def analyze_source(self, source: str, **options: Any) -> PaloAltoSourceResult:
        metrics = options.get("metrics")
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
        derived = timed("source.derive", lambda: build_derived_views(config))
        validation = timed("source.validate", lambda: validate_panos_config(config, derived))
        accounting = timed("source.accounting", lambda: build_source_accounting(config, derived))
        result = PaloAltoSourceResult(
            config=config,
            derived=derived,
            validation=validation,
            accounting=accounting,
        )
        if metrics is not None:
            metrics.set_metadata("typed_object_count", sum(
                len(value) for name in type(config).model_fields
                if name not in {"scopes", "source_inventory", "unknown_paths", "extraction_issues"}
                and isinstance((value := getattr(config, name)), list)
            ))
            metrics.set_metadata("source_object_count", len(config.source_inventory))
            metrics.set_metadata("validation_issue_count", len(validation.issues))
            metrics.total_duration_ms = (perf_counter() - started_total) * 1000
        return result

    def build_preview(self, analysis: PaloAltoSourceResult, **options: Any) -> dict[str, Any]:
        from .web_report import build_panos_preview

        return build_panos_preview(
            analysis, defer_details=bool(options.get("defer_details")),
            detail_section=options.get("detail_section"),
        )

    def export_excel(self, analysis: PaloAltoSourceResult, output: Any, profile: ExcelExportProfile | str = ExcelExportProfile.FULL, **options: Any) -> Any:
        from .export.excel import export_panos_excel

        export_panos_excel(
            analysis, output, profile=profile, source_name=options.get("source_name"),
            collection_status=options.get("collection_status"),
            collection_parts=options.get("collection_parts", ()),
            collection_warnings=options.get("collection_warnings", ()),
        )
        return output


__all__ = ["PaloAltoSourceReporter", "PaloAltoSourceResult"]
