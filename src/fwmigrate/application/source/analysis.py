"""Transport-independent source object analysis, lifecycle, and where-used services."""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.maintenance.lifecycle import (
    evaluate_fortigate_lifecycle,
    evaluate_paloalto_lifecycle,
)
from fwmigrate.analysis.objects.duplicates import find_potential_duplicates
from fwmigrate.analysis.objects.migration_readiness import migration_readiness
from fwmigrate.analysis.objects.overlaps import find_address_overlaps
from fwmigrate.analysis.objects.usage import object_usage
from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ValidationError
from fwmigrate.source_reporting.lifecycle import (
    build_fortigate_lifecycle_card,
    build_paloalto_lifecycle_card,
)


class SourceAnalysisService:
    """Runs analytical queries over analyzed vendor-native source state."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def analyze_objects(
        self,
        entry: AnalysisResult,
        analysis_type: str,
        *,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        vendor = entry.source_vendor
        if vendor not in ("fortigate", "palo_alto"):
            raise ValidationError("Object analysis supports FortiGate and Palo Alto sources")
        if analysis_type not in ("duplicates", "overlaps", "usage", "migration_readiness"):
            raise ValidationError("Unsupported object analysis")

        reporter = self.deps.source_reporters.get(vendor)
        address_report = reporter.build_preview(entry.analysis, detail_section="addresses")
        addresses = address_report.get("rows", ())

        if analysis_type == "duplicates":
            result: dict[str, Any] = {"results": find_potential_duplicates(addresses)}
        elif analysis_type == "overlaps":
            result = find_address_overlaps(addresses, offset=offset, limit=limit)
        elif analysis_type == "usage":
            result = {
                "results": [
                    object_usage(
                        row["object_id"],
                        (),
                        coverage_complete=False,
                        object_name=row.get("name"),
                        scope_id=row.get("scope_id"),
                    )
                    for row in addresses
                    if row.get("object_id")
                ]
            }
        else:
            result = {
                "results": [
                    migration_readiness(row["object_id"], None)
                    for row in addresses
                    if row.get("object_id")
                ]
            }
        return {"success": True, "analysis_type": analysis_type, **result}

    def evaluate_lifecycle(
        self,
        vendor: str,
        *,
        model: str = "",
        firmware: str = "",
        version: str = "",
        is_exact: bool = True,
    ) -> dict[str, Any]:
        normalized = (vendor or "").strip().lower()
        if normalized == "fortigate":
            result = evaluate_fortigate_lifecycle(model.strip(), firmware.strip(), cache_only=False)
            return {"success": True, "lifecycle": build_fortigate_lifecycle_card(result)}
        if normalized == "palo_alto":
            result = evaluate_paloalto_lifecycle(
                version.strip(),
                  model_raw=model.strip(),
                is_exact_version=is_exact,
                cache_only=False,
            )
            return {"success": True, "lifecycle": build_paloalto_lifecycle_card(result)}
        raise ValidationError("Unsupported lifecycle vendor")

    def search_where_used(self, entry: AnalysisResult, query: str) -> dict[str, Any]:
        vendor = entry.source_vendor
        if vendor not in {"fortigate", "palo_alto", "juniper_srx", "cisco_asa"}:
            raise ValidationError("Where-used search supports fortigate, palo_alto, juniper_srx, and cisco_asa only")
        if not isinstance(query, str) or not query.strip():
            raise ValidationError("Search query is required")

        if vendor == "fortigate":
            from fwmigrate.vendors.fortigate.where_used import search_fortigate_where_used

            return search_fortigate_where_used(
                entry.analysis.extracted.config, query,
                derived_cache=self.deps.analysis_cache, cache_key=entry.cache_key,
            )
        if vendor == "palo_alto":
            from fwmigrate.vendors.palo_alto.where_used import search_paloalto_where_used

            return search_paloalto_where_used(
                entry.analysis.config, query,
                derived_cache=self.deps.analysis_cache, cache_key=entry.cache_key,
            )
        if vendor == "cisco_asa":
            from fwmigrate.vendors.cisco_asa.where_used import search_cisco_asa_where_used

            return search_cisco_asa_where_used(entry.analysis.config, query)
        from fwmigrate.vendors.juniper_srx.where_used import search_juniper_where_used

        return search_juniper_where_used(entry.analysis, query)
