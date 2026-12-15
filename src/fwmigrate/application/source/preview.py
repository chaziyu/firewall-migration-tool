"""Transport-independent source preview presentation service."""

from __future__ import annotations

from time import perf_counter
from typing import Any

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ValidationError
from fwmigrate.source_reporting.web_report import normalize_web_report


DEFERRED_PREVIEW_SECTIONS_BY_VENDOR: dict[str, tuple[str, ...]] = {
    "fortigate": ("addresses", "source_inventory", "policies"),
    "palo_alto": ("addresses", "source_inventory", "policies"),
    "juniper_srx": (
        "addresses",
        "address_groups",
        "source_inventory",
        "policies",
        "effective_objects",
        "inheritance",
        "group_inheritance",
        "detailed_provenance",
    ),
    "cisco_asa": ("addresses", "source_inventory", "policies"),
    "cisco_ftd": ("policies",),
    "checkpoint": ("policies",),
}


def is_supported_preview_section(vendor: str | None, section: str | None) -> bool:
    """Return True when the vendor supports on-demand loading for the section."""
    if not isinstance(vendor, str) or not isinstance(section, str):
        return False
    return section in DEFERRED_PREVIEW_SECTIONS_BY_VENDOR.get(vendor, ())


class SourcePreviewService:
    """Builds normalized source preview payloads and deferred section responses."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def build_preview(
        self,
        entry: AnalysisResult,
        *,
        defer_details: bool = False,
        metrics: Any = None,
    ) -> dict[str, Any]:
        vendor = entry.source_vendor
        reporter = self.deps.source_reporters.get(vendor)
        preview_options: dict[str, Any] = {"include_source_commands": False} if vendor == "fortigate" else {}
        deferred_keys = DEFERRED_PREVIEW_SECTIONS_BY_VENDOR.get(vendor, ())
        use_defer = bool(deferred_keys) and defer_details
        if use_defer:
            preview_options["defer_details"] = True

        started = perf_counter()
        report = normalize_web_report(
            reporter.build_preview(entry.analysis, **preview_options),
            vendor,
            copy=False,
        )
        if metrics is not None:
            metrics.add("web_preview_construction", (perf_counter() - started) * 1000)

        if use_defer:
            if vendor == "juniper_srx":
                report["deferred_sections"] = report.pop("deferred_sections", {})
            else:
                summary = report["summary"]
                deferred_sections: dict[str, int] = {}
                for key in deferred_keys:
                    if key == "addresses":
                        deferred_sections["addresses"] = summary["objects"]["addresses"]
                    elif key == "source_inventory":
                        deferred_sections["source_inventory"] = summary["records"]
                    elif key == "policies":
                        deferred_sections["policies"] = summary["objects"]["policies"]
                report["deferred_sections"] = deferred_sections
        return {
            "success": True,
            **report,
            "source_evidence": entry.evidence,
            "source_digest": entry.source_digest,
            "analysis_cached": bool(entry.analysis_cached),
        }

    def build_section(self, entry: AnalysisResult, section: str) -> dict[str, Any]:
        vendor = entry.source_vendor
        if not is_supported_preview_section(vendor, section):
            raise ValidationError("Unsupported preview section")

        reporter = self.deps.source_reporters.get(vendor)
        if vendor == "juniper_srx":
            return reporter.build_preview(entry.analysis, detail_section=section)
        return reporter.build_preview(
            entry.analysis,
            detail_section=section,
            include_source_commands=False,
        )
