"""Transport-independent source object analysis, lifecycle, and where-used services."""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.maintenance import catalog_snapshot
from fwmigrate.analysis.maintenance.lifecycle import (
    evaluate_cisco_asa_lifecycle,
    evaluate_fortigate_lifecycle,
    evaluate_paloalto_lifecycle,
)
from fwmigrate.analysis.objects.workspace import AddressWorkspace
from fwmigrate.analysis.objects.migration_readiness import migration_readiness
from fwmigrate.application.contracts import AnalysisOptions, AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ValidationError
from fwmigrate.source_reporting.lifecycle import (
    build_cisco_asa_lifecycle_card,
    build_fortigate_lifecycle_card,
    build_paloalto_lifecycle_card,
)

from .object_evidence import address_rows, build_usage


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
        limit: int = 50,
        options: AnalysisOptions | None = None,
    ) -> dict[str, Any]:
        vendor = entry.source_vendor
        if vendor not in ("fortigate", "palo_alto", "checkpoint"):
            raise ValidationError("Object analysis supports FortiGate, Palo Alto and Check Point sources")
        if analysis_type not in ("duplicates", "overlaps", "usage", "migration_readiness"):
            raise ValidationError("Unsupported object analysis")

        def build() -> AddressWorkspace:
            return AddressWorkspace(address_rows(entry), build_usage(entry))

        workspace = self.deps.analysis_cache.get_or_build_derived(
            *entry.cache_key, f"objects.workspace.{entry.collection_status}", build,
        ) if entry.cache_key and self.deps.analysis_cache is not None else build()
        if analysis_type == "migration_readiness":
            # Legacy clients only. Source analysis has no target planner evidence.
            return {"success": True, "analysis_type": analysis_type,
                    "results": [migration_readiness(oid, None) for oid in workspace.rows]}
        options = options or {}
        if options.get("export") in ("csv", "xlsx"):
            from fwmigrate.source_reporting.object_analysis_export import export_analysis
            return export_analysis(workspace, analysis_type, options)
        result = workspace.query(analysis_type, options, max(0, int(offset)), max(1, min(int(limit), 100)))
        return {"success": True, "analysis_type": analysis_type, "source_digest": entry.source_digest, **result}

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
        if normalized not in {"fortigate", "palo_alto", "cisco_asa"}:
            raise ValidationError("Unsupported lifecycle vendor")
        catalog_snapshot.refresh()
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
        result = evaluate_cisco_asa_lifecycle(version.strip(), platform_hint=model.strip())
        return {"success": True, "lifecycle": build_cisco_asa_lifecycle_card(result)}

    def search_where_used(self, entry: AnalysisResult, query: str) -> dict[str, Any]:
        vendor = entry.source_vendor
        if vendor not in {"fortigate", "palo_alto", "juniper_srx", "cisco_asa", "cisco_ftd"}:
            raise ValidationError("Unsupported where-used vendor")
        if not isinstance(query, str) or not query.strip():
            raise ValidationError("Search query is required")

        if vendor == "cisco_ftd":
            from fwmigrate.vendors.cisco_ftd.where_used import FTDSearchIndex

            def build():
                return FTDSearchIndex(entry.analysis.config, entry.analysis.derived)

            index = self.deps.analysis_cache.get_or_build_derived(
                *entry.cache_key, "cisco_ftd.where_used", build
            ) if entry.cache_key and self.deps.analysis_cache is not None else build()
            return index.search(query)

        if vendor == "fortigate":
            from fwmigrate.vendors.fortigate.where_used import search_fortigate_where_used

            derived = getattr(entry.analysis, "derived", None)
            return search_fortigate_where_used(
                entry.analysis.extracted.config, query,
                derived_cache=self.deps.analysis_cache, cache_key=entry.cache_key,
                relationship_context=getattr(derived, "relationship_context", None),
            )
        if vendor == "palo_alto":
            from fwmigrate.vendors.palo_alto.where_used import search_paloalto_where_used

            return search_paloalto_where_used(
                entry.analysis.config, query,
                relationships=getattr(entry.analysis, "relationships", None),
                derived_cache=self.deps.analysis_cache, cache_key=entry.cache_key,
            )
        if vendor == "cisco_asa":
            from fwmigrate.vendors.cisco_asa.where_used import search_cisco_asa_where_used

            return search_cisco_asa_where_used(entry.analysis.config, query)
        from fwmigrate.vendors.juniper_srx.where_used import search_juniper_where_used

        return search_juniper_where_used(entry.analysis, query)
