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
from fwmigrate.source_reporting.security_profiles import (
    PROFILE_KEYS, apply_projection, fortigate_profile_collection, profile_projection,
)
from fwmigrate.source_reporting.web_report import normalize_web_report
from fwmigrate.source_reporting.policy_relationships import (
    fortigate_relationships, fortigate_sdwan_consumers, palo_alto_relationships, supported_relationship_section,
)


PROFILE_SECTIONS = {
    "fortigate": (*PROFILE_KEYS["fortigate"], "proxy_policies"),
    "palo_alto": (*PROFILE_KEYS["palo_alto"], "default_security_rules", "decryption_rules", "dos_rules"),
}

DEFERRED_PREVIEW_SECTIONS_BY_VENDOR: dict[str, tuple[str, ...]] = {
    "fortigate": ("addresses", "address_groups", "services", "source_inventory", "policies", "certificates", *PROFILE_SECTIONS["fortigate"]),
    "palo_alto": ("addresses", "source_inventory", "policies", "unresolved_references", "certificates", *PROFILE_SECTIONS["palo_alto"]),
    "juniper_srx": (
        "extraction_coverage",
        "services",
        "service_groups",
        "idp_rules",
        "utm_profiles",
        "juniper_firewall_filters",
        "juniper_nat_pools",
        "juniper_dhcp_pools",
        "addresses",
        "address_groups",
        "source_inventory",
        "policies",
        "effective_objects",
        "inheritance",
        "group_inheritance",
        "detailed_provenance",
    ),
    "cisco_asa": ("addresses", "source_inventory", "extraction_coverage", "policies"),
    "cisco_ftd": ("addresses", "address_groups", "policies", "source_inventory", "extraction_coverage", "unresolved_references", "generated_objects", "inspection_policies",
                   "security_intelligence", "url_objects", "archived_vpn_evidence", "archived_ha_evidence",
                   "archived_interface_evidence", "archived_acl_evidence", "archived_object_evidence",
                   "archived_platform_evidence", "system_settings", "fmc_coverage",
                   "fmc_system_configuration", "fmc_protocol_inspection", "fmc_interface_settings", "fmc_routing_settings",
                   "vpn_policy_settings", "network_discovery", "rule_classifications", "external_ca_metadata",
                   "file_lists", "geolocation_configuration", "url_reputation",
                   "intrusion_policies", "network_analysis_policies", "variable_sets",
                   "inspection_settings", "intrusion_rule_overrides", "address_pools",
                   "dns_policies", "file_policies", "decryption_policies",
                   "security_intelligence_policies", "access_control_policies", "prefilter_policies",
                   "prefilter_rules", "identity_policies", "realms",
                  "fmc_users", "realm_user_groups", "realm_users", "local_realm_users",
                   "url_categories", "security_zones", "ra_vpn_policies",
                   "ra_vpn_connection_profiles", "group_policies", "ike_policies",
                   "ipsec_proposals", "access_control_logging_settings",
    ),
    "checkpoint": ("policies", "addresses", "address_groups", "services", "service_groups", "nat", "checkpoint_vpn_inspector", "source_inventory", "extraction_coverage"),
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
        key = "identity.projection"

        def build():
            analysis = entry.analysis
            config = analysis.extracted.config if vendor == "fortigate" else analysis.config
            if certificates:
                return certificate_metadata(vendor, config.certificates.certificates if vendor in ("fortigate", "palo_alto") else config.certificates)
            version = analysis.extracted.source_metadata.fortios_version if vendor == "fortigate" else None
            return identity_projection(vendor, config, analysis.derived, version)

        if entry.cache_key and not certificates:
            return self.deps.analysis_cache.get_or_build_derived(*entry.cache_key, key, build)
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

    def policy_relationships(self, entry, section: str, object_id: str) -> dict[str, Any]:
        vendor = entry.source_vendor
        if not supported_relationship_section(vendor, section):
            raise ValidationError("Unsupported relationship section")
        analysis = entry.analysis
        if section in ("ha_config", "interfaces", "interface_topology", "management_profiles"):
            from fwmigrate.source_reporting.system_relationships import fortigate_system_relationships, palo_alto_management_relationships
            if vendor == "fortigate":
                edges = fortigate_system_relationships(analysis.extracted.config, analysis.derived.references, section, object_id)
            else:
                edges = palo_alto_management_relationships(analysis.config, analysis.derived.reference_index, section, object_id)
        elif section == "routes":
            from fwmigrate.source_reporting.route_relationships import fortigate_route_relationships, palo_alto_route_relationships
            if vendor == "fortigate":
                edges = fortigate_route_relationships(analysis.extracted.config, analysis.derived.references, object_id)
            else:
                edges = palo_alto_route_relationships(analysis.config, analysis.derived.reference_resolutions,
                                                      analysis.derived.topology_relationships, object_id)
        elif vendor == "fortigate" and section == "sdwan":
            edges = fortigate_sdwan_consumers(analysis.extracted.config, analysis.derived.references, object_id)
        elif vendor == "fortigate":
            edges = fortigate_relationships(
                analysis.extracted.config, analysis.derived.references, section, object_id,
                service_rows=analysis.report_context.service_rows,
            )
        else:
            edges = palo_alto_relationships(analysis.config, analysis.derived.reference_resolutions, section, object_id)
        return {"edges": edges, "coverage": "available configured references", "source_digest": entry.source_digest}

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
        # FTD validation already carries explicit reference-index links. Other
        # adapters retain their reference records as informational findings.
        if vendor != "cisco_ftd":
            from fwmigrate.source_reporting.diagnostics import append_reference_findings

            sections = report["sections"]
            references = sections.get("unresolved_references") or ()
            if vendor == "palo_alto" and report.get("summary", {}).get("unresolved_references"):
                references = reporter.build_preview(entry.analysis, detail_section="unresolved_references").get("unresolved_references", ())
            append_reference_findings(sections, references)
        if vendor in PROFILE_SECTIONS and not use_defer:
            apply_projection(report["sections"], self._profiles(entry))
        if vendor in PROFILE_SECTIONS:
            apply_identity_projection(report["sections"], self._identity_data(entry))
            if not use_defer:
                self._certificate_validity(entry, report["sections"].get("certificates", []))
        if metrics is not None:
            metrics.add("web_preview_construction", (perf_counter() - started) * 1000)

        if use_defer:
            if vendor in {"juniper_srx", "checkpoint"}:
                report["deferred_sections"] = report.pop("deferred_sections", {})
            else:
                vendor_counts_fn = getattr(reporter, "deferred_section_counts", None)
                vendor_counts = vendor_counts_fn(entry.analysis) if callable(vendor_counts_fn) else None
                if vendor_counts is not None:
                    report["deferred_sections"] = vendor_counts
                else:
                    summary = report["summary"]
                    deferred_sections: dict[str, int] = {}
                    for key in deferred_keys:
                        if key == "addresses":
                            deferred_sections["addresses"] = summary["objects"]["addresses"]
                        elif key == "address_groups":
                            count = (
                                summary["objects"].get("address_groups")
                                if "address_groups" in summary.get("objects", {})
                                else len(entry.analysis.extracted.config.objects.address_groups) if vendor in ("fortigate", "palo_alto")
                                else len(entry.analysis.extracted.config.address_groups)
                            )
                            if count:
                                deferred_sections[key] = count
                        elif key == "services":
                            count = (len(entry.analysis.report_context.service_rows[0]) if vendor == "fortigate"
                                     else len(entry.analysis.derived.services.services))
                            if count:
                                deferred_sections[key] = count
                        elif key == "unresolved_references":
                            count = summary["unresolved_references"]
                            if count:
                                deferred_sections[key] = count
                        elif key == "source_inventory":
                            count = summary.get("records", summary.get("source_inventory_count", summary.get("backup_section_counts", {}).get("source_inventory", 0)))
                            if count:
                                deferred_sections["source_inventory"] = count
                        elif key == "extraction_coverage":
                            count = summary.get("diagnostic_coverage_count", summary.get("source_sections", summary.get("backup_section_counts", {}).get(key, 0)))
                            if count:
                                deferred_sections[key] = count
                        elif key == "policies":
                            deferred_sections["policies"] = summary["objects"]["policies"]
                        elif key == "generated_objects" and summary.get("generated_objects"):
                            deferred_sections[key] = summary["generated_objects"]
                        elif count := summary.get("backup_section_counts", {}).get(key):
                            deferred_sections[key] = count
                    if vendor in PROFILE_SECTIONS:
                        config = entry.analysis.extracted.config if vendor == "fortigate" else entry.analysis.config
                        for key in ("certificates", *PROFILE_SECTIONS[vendor]):
                            count = len(fortigate_profile_collection(config, key) if vendor == "fortigate"
                                        else getattr(config, key))
                            if count:
                                deferred_sections[key] = count
                    report["deferred_sections"] = deferred_sections
        source_evidence = entry.evidence
        if entry.source_vendor == "fortigate" and isinstance(source_evidence, dict):
            source_evidence = {
                key: value
                for key, value in source_evidence.items()
                if key != "source_text"
            }
        return {
            "success": True,
            **report,
            "source_evidence": source_evidence,
            "source_vendor": entry.source_vendor,
            "source_name": (
                source_evidence.get("source_name")
                if isinstance(source_evidence, dict)
                else None
            ),
            "source_digest": entry.source_digest,
            "evidence_id": entry.evidence_id,
            "analysis_cached": bool(entry.analysis_cached),
        }

    def build_section_page(self, entry: AnalysisResult, section: str, page: dict) -> dict[str, Any]:
        """Return one bounded page, with search applied before slicing."""
        from json import dumps
        from fwmigrate.source_reporting.pagination import select_page

        if not isinstance(page, dict):
            raise ValidationError("Invalid report page.")
        offset, limit, search = page.get("offset", 0), page.get("limit", 250), page.get("search", "")
        if (type(offset) is not int or not 0 <= offset <= 10_000_000
                or type(limit) is not int or not 1 <= limit <= 500
                or not isinstance(search, str) or len(search) > 256):
            raise ValidationError("Invalid report page.")
        cache = self.deps.analysis_cache
        # Existing cache owns the projection and enforces its existing memory budget.
        # Certificate validity is time-dependent, so do not cache that projection.
        if entry.cache_key and cache is not None and section != "certificates":
            response = cache.get_or_build_derived(
                *entry.cache_key, f"preview.page.{section}.{entry.evidence_id}.{entry.collection_status}",
                lambda: self.build_section(entry, section))
        else:
            response = self.build_section(entry, section)
        rows = response["rows"]
        needle = search.strip().casefold()
        candidates, matched = select_page(
            rows, offset, limit,
            (lambda row: needle in dumps(row, ensure_ascii=False, default=str).casefold()) if needle else None,
        )
        result = []
        size = 0
        for row in candidates:
            charge = len(dumps(row, ensure_ascii=False, default=str).encode("utf-8")) + 1
            if size + charge > 4 * 1024**2:
                if not result:
                    raise ValidationError("One report row exceeds the page size limit.")
                break
            result.append(row)
            size += charge
        return {"rows": result, "total": matched, "total_unfiltered": len(rows),
                "offset": offset, "next_offset": offset + len(result) if offset + len(result) < matched else None}

    def build_section(self, entry: AnalysisResult, section: str) -> dict[str, Any]:
        vendor = entry.source_vendor
        if not is_supported_preview_section(vendor, section):
            raise ValidationError("Unsupported preview section")

        reporter = self.deps.source_reporters.get(vendor)
        if vendor == "juniper_srx":
            if section == "effective_objects" and entry.cache_key and self.deps.analysis_cache is not None:
                return self.deps.analysis_cache.get_or_build_derived(
                    *entry.cache_key, "juniper.preview.effective_objects",
                    lambda: reporter.build_preview(entry.analysis, detail_section=section),
                )
            return reporter.build_preview(entry.analysis, detail_section=section)
        response = reporter.build_preview(
            entry.analysis,
            detail_section=section,
            include_source_commands=False,
        )
        if section == "certificates":
            sections = {section: response["rows"]}
            apply_identity_projection(sections, self._identity_data(entry))
            self._certificate_validity(entry, sections[section])
            return {"rows": sections[section]}
        if vendor in PROFILE_SECTIONS and (section == "policies" or section in PROFILE_SECTIONS[vendor]):
            apply_projection({section: response["rows"]}, self._profiles(entry))
        return response
