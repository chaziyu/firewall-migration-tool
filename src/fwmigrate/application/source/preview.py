"""Transport-independent source preview presentation service."""

from __future__ import annotations

from time import perf_counter
from typing import Any

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ValidationError
from fwmigrate.source_reporting.web_report import normalize_web_report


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
        use_defer = vendor in {"fortigate", "palo_alto", "juniper_srx", "cisco_asa"} and defer_details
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
                report["deferred_sections"] = {
                    "addresses": summary["objects"]["addresses"],
                    "source_inventory": summary["records"],
                }
        return {
            "success": True,
            **report,
            "source_evidence": entry.evidence,
            "source_digest": entry.source_digest,
        }

    def build_section(self, entry: AnalysisResult, section: str) -> dict[str, Any]:
        vendor = entry.source_vendor
        if vendor == "juniper_srx":
            if section not in (
                "addresses",
                "address_groups",
                "source_inventory",
                "policies",
                "effective_objects",
                "inheritance",
                "group_inheritance",
                "detailed_provenance",
            ):
                raise ValidationError("Unsupported preview section")
        elif vendor not in ("fortigate", "palo_alto", "cisco_asa") or section not in (
            "addresses",
            "source_inventory",
            "policies",
        ):
            raise ValidationError("Unsupported preview section")

        reporter = self.deps.source_reporters.get(vendor)
        if vendor == "juniper_srx":
            return reporter.build_preview(entry.analysis, detail_section=section)
        if section == "policies":
            report = normalize_web_report(
                reporter.build_preview(
                    entry.analysis,
                    defer_details=True,
                    include_source_commands=False,
                ),
                vendor,
                copy=False,
            )
            return {"rows": report["sections"]["policies"]}
        return reporter.build_preview(
            entry.analysis,
            detail_section=section,
            include_source_commands=False,
        )
