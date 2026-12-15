"""Transport-independent source preview presentation service."""

from __future__ import annotations

from datetime import datetime, timezone
from os import getenv
from time import perf_counter
from typing import Any

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ValidationError
from fwmigrate.source_reporting.identity import (
    apply_certificate_metadata,
    apply_identity_projection,
    certificate_metadata,
    identity_projection,
)
from fwmigrate.source_reporting.security_profiles import PROFILE_KEYS, apply_projection, profile_projection
from fwmigrate.source_reporting.web_report import normalize_web_report


PROFILE_SECTIONS = {
    "fortigate": (*PROFILE_KEYS["fortigate"], "proxy_policies"),
    "palo_alto": (*PROFILE_KEYS["palo_alto"], "default_security_rules", "decryption_rules", "dos_rules"),
}

DEFERRED_PREVIEW_SECTIONS_BY_VENDOR: dict[str, tuple[str, ...]] = {
    "fortigate": ("addresses", "source_inventory", "policies", "certificates", *PROFILE_SECTIONS["fortigate"]),
    "palo_alto": ("addresses", "source_inventory", "policies", "certificates", *PROFILE_SECTIONS["palo_alto"]),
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

    def _identity_data(self, entry, *, certificates=False):
        vendor = entry.source_vendor
        key = "identity.certificates" if certificates else "identity.projection"

        def build():
            analysis = entry.analysis
            config = analysis.extracted.config if vendor == "fortigate" else analysis.config
            if certificates:
                return certificate_metadata(vendor, config.certificates)
            version = analysis.extracted.source_metadata.fortios_version if vendor == "fortigate" else None
            return identity_projection(vendor, config, analysis.derived, version)

        if entry.cache_key:
            return self.deps.analysis_cache.get_or_build_derived(*entry.cache_key, key, build)
        return build()

    def _certificate_rows(self, entry, sections=None):
        def build():
            if sections is not None:
                return sections.get("certificates", [])
            reporter = self.deps.source_reporters.get(entry.source_vendor)
            return reporter.build_preview(entry.analysis, defer_details=True,
                                          include_source_commands=False)["sections"].get("certificates", [])

        if entry.cache_key:
            return self.deps.analysis_cache.get_or_build_derived(*entry.cache_key, "identity.certificate_rows", build)
        return build()

    def _certificate_validity(self, entry, rows):
        try:
            warning_days = max(0, int(getenv("FWMIGRATE_CERTIFICATE_WARNING_DAYS", "30")))
        except ValueError:
            warning_days = 30
        apply_certificate_metadata(rows, self._identity_data(entry, certificates=True),
                                   now=datetime.now(timezone.utc), warning_days=warning_days)

    def identity_references(self, entry, section: str, object_id: str) -> dict[str, Any]:
        if entry.source_vendor not in PROFILE_SECTIONS:
            return {"dependencies": [], "consumers": []}
        patch = next((row for row in self._identity_data(entry).get(section, ())
                      if row["object_id"] == object_id), {})
        return {"dependencies": patch.get("identity_dependencies", []),
                "consumers": patch.get("identity_consumers", [])}

    def _profiles(self, entry):
        vendor = entry.source_vendor
        def build():
            analysis = entry.analysis
            config = analysis.extracted.config if vendor == "fortigate" else analysis.config
            return profile_projection(vendor, config, analysis.derived,
                                      complete=entry.collection_status in (None, "SUCCESS"))

        if entry.cache_key:
            return self.deps.analysis_cache.get_or_build_derived(
                *entry.cache_key, f"profiles.projection.{entry.collection_status}", build)
        return build()

    def _profile_rows(self, entry, sections=None):
        vendor = entry.source_vendor
        def build():
            source = sections
            if source is None:
                reporter = self.deps.source_reporters.get(vendor)
                source = reporter.build_preview(entry.analysis, defer_details=True, include_source_commands=False)["sections"]
            return {key: source[key] for key in PROFILE_SECTIONS[vendor] if source.get(key)}

        if entry.cache_key:
            return self.deps.analysis_cache.get_or_build_derived(*entry.cache_key, "profiles.rows", build)
        return build()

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
        if vendor in PROFILE_SECTIONS and not use_defer:
            apply_projection(report["sections"], self._profiles(entry))
        if vendor in PROFILE_SECTIONS:
            apply_identity_projection(report["sections"], self._identity_data(entry))
            if not use_defer:
                self._certificate_validity(entry, report["sections"].get("certificates", []))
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
                if vendor in PROFILE_SECTIONS:
                    certificate_rows = self._certificate_rows(entry, report["sections"])
                    if certificate_rows:
                        deferred_sections["certificates"] = len(certificate_rows)
                        report["sections"]["certificates"] = []
                    for key, rows in self._profile_rows(entry, report["sections"]).items():
                        deferred_sections[key] = len(rows)
                        report["sections"][key] = []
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
        if section == "certificates":
            sections = {section: [dict(row) for row in self._certificate_rows(entry)]}
            apply_identity_projection(sections, self._identity_data(entry))
            self._certificate_validity(entry, sections[section])
            return {"rows": sections[section]}
        if section in PROFILE_SECTIONS.get(vendor, ()):
            rows = self._profile_rows(entry).get(section, ())
            response = {"rows": [dict(row) for row in rows]}
        else:
            response = reporter.build_preview(
                entry.analysis,
                detail_section=section,
                include_source_commands=False,
            )
        if vendor in PROFILE_SECTIONS and (section == "policies" or section in PROFILE_SECTIONS[vendor]):
            apply_projection({section: response["rows"]}, self._profiles(entry))
        return response
