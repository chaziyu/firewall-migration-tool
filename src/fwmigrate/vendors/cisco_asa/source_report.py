"""Cisco ASA vendor-native source extraction."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

from fwmigrate.source_reporting.options import ExcelExportProfile

from .model.source import CiscoASAConfig

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from .accounting import build_asa_source_accounting
from .coverage import classify_cisco_asa_coverage
from .derived import ASADerivedViews, build_asa_derived_views
from .validation import ASAValidationResult, validate_asa_config
from .section_scanner import scan_cisco_asa_lines
from .transcript import clean_cisco_asa_transcript
from .sanitizer import sanitize_cisco_asa_source


def _sanitize(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_cisco_asa_source(value)
    if isinstance(value, list):
        for idx, item in enumerate(value):
            updated = _sanitize(item)
            if updated is not item:
                value[idx] = updated
        return value
    if isinstance(value, dict):
        return {key: _sanitize(item) for key, item in sanitize_source_attributes(value).items()}
    fields = getattr(type(value), "model_fields", None)
    if fields is not None:
        for name in fields:
            current = getattr(value, name)
            updated = _sanitize(current)
            if updated is not current:
                setattr(value, name, updated)
    return value


@dataclass(frozen=True)
class ASASourceResult:
    config: CiscoASAConfig
    source_sections: list[Any]
    inventory_items: list[Any]
    unsupported_items: list[Any]
    derived: ASADerivedViews
    validation: ASAValidationResult


class CiscoASASourceReporter:
    vendor_id = "cisco_asa"
    display_name = "Cisco ASA"
    supported_extensions = (".cfg", ".txt", ".conf")

    def analyze_source(self, source: str, **options: Any) -> ASASourceResult:
        return extract_cisco_asa_source(source, zone_mapping=options.get("zone_mapping"))

    def build_preview(self, analysis: ASASourceResult, **options: Any) -> dict[str, Any]:
        from .web_report import build_asa_preview

        return build_asa_preview(analysis, **options)

    def export_excel(self, analysis: ASASourceResult, output: Any, profile: ExcelExportProfile | str = ExcelExportProfile.FULL, **options: Any) -> Any:
        from .export.excel import export_asa_excel

        return export_asa_excel(
            analysis, output, profile=profile,
            source_name=options.get("source_name"),
            collection_status=options.get("collection_status"),
            collection_parts=options.get("collection_parts", ()),
            collection_warnings=options.get("collection_warnings", ()),
        )


def extract_cisco_asa_source(
    text: str,
    zone_mapping: Optional[Dict[str, str]] = None,
) -> ASASourceResult:
    text = sanitize_cisco_asa_source(clean_cisco_asa_transcript(text))
    lines = text.splitlines()
    sections, contexts = scan_cisco_asa_lines(lines)
    classify_cisco_asa_coverage(sections)
    from .parser import CiscoASAParser

    parser = CiscoASAParser(text, zone_mapping=zone_mapping, lines=lines, line_contexts=contexts)
    config = parser.parse_raw()
    inventory, unsupported = build_asa_source_accounting(text, sections, config, lines=lines, sanitized=True)
    config = _sanitize(config)
    derived = build_asa_derived_views(config)
    return ASASourceResult(
        config=config,
        source_sections=sections,
        inventory_items=inventory,
        unsupported_items=unsupported,
        derived=derived,
        validation=validate_asa_config(config, derived),
    )


__all__ = ["ASASourceResult", "CiscoASASourceReporter", "extract_cisco_asa_source"]

