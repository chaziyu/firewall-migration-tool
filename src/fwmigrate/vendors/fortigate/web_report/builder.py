"""FortiGate web report assembly and summary builder."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from fwmigrate.analysis.maintenance.lifecycle import evaluate_fortigate_lifecycle
from fwmigrate.source_reporting.lifecycle import build_fortigate_lifecycle_card
from fwmigrate.source_reporting.object_relationships import fortigate_address_references
from ..address_semantics import classify_address
from ..derived import DerivedViews
from ..extraction.result import ExtractionResult
from ..model.config import FortiGateConfig
from ..model._collections import collection_at
from ..report_values import fctems_inventory_counts, replacement_message_rows
from ..validation.index import ValidationIssueIndex
from ..validation.models import ValidationResult
from .network import build_network_sections
from .objects import build_address_group_rows, build_object_sections, build_service_rows
from .policies import build_firewall_policy_rows, build_policy_sections, build_proxy_policy_rows
from .sections import _address_rows, _interface_topology_rows
from .shared import _source_evidence
from .summary import _object_counts
from .system import DEFERRED_SYSTEM_SECTIONS, build_deferred_system_section, build_system_sections
from .vpn import build_vpn_sections


_SECTION_COLLECTIONS = {
    "profile_groups": ("security", "profile_groups"),
    "ips_sensors": ("security", "ips_sensors"),
    "antivirus_profiles": ("security", "antivirus_profiles"),
    "webfilter_profiles": ("security", "web_filter_profiles"),
    "dnsfilter_profiles": ("security", "dns_filter_profiles"),
    "application_lists": ("security", "application_lists"),
    "ssl_ssh_profiles": ("security", "ssl_ssh_profiles"),
    "file_filter_profiles": ("security", "file_filter_profiles"),
    "emailfilter_profiles": ("security", "email_filter_profiles"),
    "voip_profiles": ("security", "voip_profiles"),
    "waf_profiles": ("security", "waf_profiles"),
    "dlp_profiles": ("security", "dlp_profiles"),
    "certificates": ("certificates", "certificates"),
    "proxy_policies": ("firewall", "proxy_policies"),
}


def build_web_report(
    config: FortiGateConfig,
    derived: DerivedViews,
    validation: ValidationResult,
    *,
    top_level_sections: int,
    extracted: ExtractionResult | None = None,
    include_source_commands: bool = True,
    defer_details: bool = False,
    detail_section: str | None = None,
    source_coverage: tuple[tuple[str, ...], dict[str, int]] | None = None,
) -> dict[str, Any]:
    """Build a secret-safe presentation model for the browser report."""
    if detail_section == "source_inventory":
        return {
            "rows": _source_evidence(
                extracted,
                include_commands=include_source_commands,
                source_coverage=source_coverage,
            )[1]["source_inventory"]
            if extracted
            else []
        }
    issue_index = ValidationIssueIndex(validation)
    version = extracted.source_metadata.fortios_version if extracted else None
    if detail_section == "addresses":
        return {
            "rows": _address_rows(
                config,
                issue_index,
                version,
                fortigate_address_references(config, derived.references),
            )
        }
    if detail_section == "address_groups":
        return {"rows": build_address_group_rows(config, derived, issue_index)}
    if detail_section == "services":
        return {"rows": build_service_rows(derived, issue_index)}
    if detail_section == "policies":
        return {"rows": build_firewall_policy_rows(config, derived, issue_index)}
    if detail_section == "proxy_policies":
        return {"rows": build_proxy_policy_rows(config, derived)}
    if detail_section in DEFERRED_SYSTEM_SECTIONS:
        return {"rows": build_deferred_system_section(config, derived, detail_section)}

    severity_counts: dict[str, int] = defaultdict(int)
    validation_rows = []
    for issue in validation.issues:
        severity = getattr(issue.severity, "value", str(issue.severity))
        severity_counts[severity] += 1
        validation_rows.append(
            {
                "severity": severity,
                "domain": issue.domain,
                "vdom": issue.vdom,
                "object_name": issue.object_name,
                "field": issue.field,
                "message": issue.message,
            }
        )

    unresolved = [
        {
            "source_kind": item.source_kind,
            "vdom": item.source_vdom,
            "source_name": item.source_name,
            "source_field": item.source_field,
            "reference": item.reference,
            "expected_kinds": [kind.value for kind in item.expected_kinds],
        }
        for item in derived.broken_references
    ]

    object_sections = build_object_sections(
        config,
        derived,
        issue_index,
        version=version,
        defer_details=defer_details,
    )
    policy_sections = build_policy_sections(config, derived, issue_index, defer_details=defer_details)
    network_sections = build_network_sections(config, derived, issue_index)
    vpn_sections = build_vpn_sections(config, derived, issue_index, version=version)
    system_sections = build_system_sections(config, derived, issue_index, defer_details=defer_details)

    combined_sections = {
        **object_sections,
        **policy_sections,
        **network_sections,
        **vpn_sections,
        **system_sections,
        "replacement_messages": list(replacement_message_rows(extracted.source_objects)) if extracted is not None else [],
        "validation": validation_rows,
        "unresolved_references": unresolved,
    }
    vdoms = sorted(
        {
            row["vdom"]
            for key, rows in combined_sections.items()
            if key not in {"addresses", "address_groups", "services", "policies"} and isinstance(rows, list)
            for row in rows
            if isinstance(row, dict) and row.get("vdom")
        }
        | {item.vdom for item in config.objects.addresses if item.vdom}
        | {item.vdom for item in config.firewall.firewall_policies if item.vdom}
        | {item.vdom for item in config.objects.address_groups if item.vdom}
        | {item.vdom for item in derived.services.services if item.vdom}
        | {item.vdom for key in (*DEFERRED_SYSTEM_SECTIONS, "proxy_policies")
           for item in collection_at(config, _SECTION_COLLECTIONS[key]) if getattr(item, "vdom", None)}
    )

    evidence_summary, evidence_sections = (
        _source_evidence(
            extracted,
            include_commands=include_source_commands,
            include_inventory=not defer_details,
            source_coverage=source_coverage,
        )
        if extracted is not None
        else ({}, {})
    )
    meta = extracted.source_metadata if extracted is not None else None
    address_kind_counts = Counter(
        classify_address(item, fortios_version=meta.fortios_version if meta else None).address_kind.value
        for item in config.objects.addresses
    )
    address_scope_counts = Counter(str(item.vdom or "<unscoped>") for item in config.objects.addresses)
    source_meta_dict = (
        {
            "fortios_version": meta.fortios_version,
            "hardware_model": meta.hardware_model,
            "firmware_build": meta.firmware_build,
            "serial_number": meta.serial_number,
        }
        if meta is not None
        else {}
    )
    lifecycle_result = evaluate_fortigate_lifecycle(
        meta.hardware_model if meta is not None else None,
        meta.fortios_version if meta is not None else None,
        serial_raw=meta.serial_number if meta is not None else None,
        cache_only=True,
    )
    return {
        "vendor": "fortigate",
        "summary": {
            **evidence_summary,
            "source_metadata": source_meta_dict,
            "lifecycle": build_fortigate_lifecycle_card(lifecycle_result),
            "top_level_sections": top_level_sections,
            "objects": _object_counts(config),
            "fctems_inventory": fctems_inventory_counts(config.identity.forticlient_ems_entries),
            "address_inventory": {
                "total": len(config.objects.addresses),
                "loaded": len(config.objects.addresses),
                "by_kind": dict(address_kind_counts),
                "by_scope": dict(address_scope_counts),
                "completeness": "unknown",
            },
            "validation": {
                "issue_count": len(validation_rows),
                "severity_counts": dict(severity_counts),
            },
            "vdoms": vdoms,
            "scopes": vdoms,
        },
        "sections": {
            **evidence_sections,
            **combined_sections,
            "interface_topology": _interface_topology_rows(
                network_sections["interfaces"],
                vpn_sections["vpn_tunnels"],
            ),
        },
    }
