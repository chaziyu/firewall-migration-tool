"""PAN-OS vendor-native source reporting adapter for the shared application contract."""

from __future__ import annotations

from typing import Any

from fwmigrate.source_reporting.options import ExcelExportProfile

from .pipeline import PaloAltoSourceResult, run_panos_pipeline


class PaloAltoSourceReporter:
    vendor_id = "palo_alto"
    display_name = "Palo Alto Networks (PAN-OS / Panorama)"
    supported_extensions = (".xml",)

    def analyze_source(self, source: str, **options: Any) -> PaloAltoSourceResult:
        return run_panos_pipeline(source, metrics=options.get("metrics"))

    def deferred_section_counts(self, analysis: PaloAltoSourceResult) -> dict[str, int]:
        """Return non-empty deferred section row counts owned by PAN-OS reporting."""
        from fwmigrate.source_reporting.security_profiles import PROFILE_KEYS

        from .model.config import get_panos_collection

        config = analysis.config
        counts: dict[str, int] = {
            "addresses": len(config.objects.addresses),
            "policies": len(config.firewall.security_rules),
        }
        source_inventory = len(config.source_inventory)
        if source_inventory:
            counts["source_inventory"] = source_inventory
        unresolved = sum(
            item.status == "UNRESOLVED"
            for item in analysis.relationships.reference_resolutions
        )
        if unresolved:
            counts["unresolved_references"] = unresolved
        for key in (
            "certificates",
            *PROFILE_KEYS["palo_alto"],
            "default_security_rules",
            "decryption_rules",
            "dos_rules",
        ):
            count = len(get_panos_collection(config, key))
            if count:
                counts[key] = count
        return counts

    def build_preview(self, analysis: PaloAltoSourceResult, **options: Any) -> dict[str, Any]:
        from .reporting.web import build_panos_preview

        return build_panos_preview(
            analysis,
            defer_details=bool(options.get("defer_details")),
            detail_section=options.get("detail_section"),
        )

    def export_excel(
        self,
        analysis: PaloAltoSourceResult,
        output: Any,
        profile: ExcelExportProfile | str = ExcelExportProfile.FULL,
        **options: Any,
    ) -> Any:
        from .reporting.excel import export_panos_excel

        export_panos_excel(
            analysis,
            output,
            profile=profile,
            source_name=options.get("source_name"),
            collection_status=options.get("collection_status"),
            collection_parts=options.get("collection_parts", ()),
            collection_warnings=options.get("collection_warnings", ()),
        )
        return output


__all__ = ["PaloAltoSourceReporter", "PaloAltoSourceResult"]
