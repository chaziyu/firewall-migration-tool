"""FortiGate web report assembly and summary builder."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any

from fwmigrate.analysis.maintenance.lifecycle import evaluate_fortigate_lifecycle
from fwmigrate.source_reporting.lifecycle import build_fortigate_lifecycle_card
from fwmigrate.source_reporting.object_relationships import fortigate_address_references
from ..derived import DerivedViews
from ..extraction.result import ExtractionResult
from ..model._collections import collection_at
from ..model.config import FortiGateConfig
from ..reporting.context import ReportContext
from ..reporting.evidence import source_evidence
from ..reporting.system import replacement_message_rows
from ..reporting.service_projection import count_projected_services
from ..reporting.validation import project_validation_rows
from ..validation.models import ValidationResult
from .network import build_network_sections
from .objects import build_address_group_rows, build_object_sections, build_service_rows
from .policies import build_firewall_policy_rows, build_policy_sections, build_proxy_policy_rows
from .sections import _address_rows, _interface_topology_rows
from .system import build_deferred_system_section, build_system_sections
from .vpn import build_vpn_sections


def _build_detail_section(
    detail_section: str,
    ctx: ReportContext,
    *,
    include_source_commands: bool,
    source_coverage: tuple[tuple[str, ...], dict[str, int]] | None,
) -> list[Any] | None:
    """Dispatch a single deferred Web detail section via the shared ReportContext."""
    section = SECTIONS_BY_KEY.get(detail_section)
    if section is not None:
        return section.rows(ctx, include_source_commands=include_source_commands, source_coverage=source_coverage)
    return None


def _detail_source_inventory(
    ctx: ReportContext,
    *,
    include_source_commands: bool,
    source_coverage: tuple[tuple[str, ...], dict[str, int]] | None,
) -> list[Any]:
    if ctx.extracted is None:
        return []
    cov = source_coverage if source_coverage is not None else ctx.source_coverage
    return source_evidence(
        ctx.extracted,
        include_commands=include_source_commands,
        source_coverage=cov,
    )[1]["source_inventory"]


@dataclass(frozen=True, slots=True)
class ReportSection:
    key: str
    rows: Any
    count: Any
    collection: tuple[str, str] | None = None
    always_count: bool = False
    system: bool = False


def _system_section(key, collection):
    return ReportSection(
        key, lambda ctx, **_: build_deferred_system_section(ctx.config, ctx.derived, key),
        lambda ctx: len(collection_at(ctx.config, collection)), collection, system=True,
    )


_SYSTEM_COLLECTIONS = {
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
}
REPORT_SECTIONS = (
    ReportSection("source_inventory", _detail_source_inventory, lambda ctx: len(ctx.extracted.source_objects) if ctx.extracted else 0),
    ReportSection("addresses", lambda ctx, **_: _address_rows(
        ctx.config, ctx.validation_index, ctx.version,
        fortigate_address_references(ctx.config, ctx.derived.references),
        semantics=ctx.derived.address_semantics,
    ), lambda ctx: len(ctx.config.objects.addresses), always_count=True),
    ReportSection("address_groups", lambda ctx, **_: build_address_group_rows(
        ctx.config, ctx.derived, ctx.validation_index
    ), lambda ctx: len(ctx.config.objects.address_groups)),
    ReportSection("services", lambda ctx, **_: build_service_rows(ctx.derived, ctx.validation_index, ctx.service_rows),
                  lambda ctx: count_projected_services(ctx.derived.services)),
    ReportSection("policies", lambda ctx, **_: build_firewall_policy_rows(
        ctx.config, ctx.derived, ctx.validation_index, nat_data=ctx.policy_nat_index
    ), lambda ctx: len(ctx.config.firewall.firewall_policies), always_count=True),
    ReportSection("proxy_policies", lambda ctx, **_: build_proxy_policy_rows(ctx.config, ctx.derived),
                  lambda ctx: len(ctx.config.firewall.proxy_policies), ("firewall", "proxy_policies")),
    *(_system_section(key, collection) for key, collection in _SYSTEM_COLLECTIONS.items()),
)
SECTIONS_BY_KEY = {section.key: section for section in REPORT_SECTIONS}


def deferred_section_counts(ctx):
    return {section.key: count for section in REPORT_SECTIONS
            if (count := section.count(ctx)) or section.always_count}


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
    report_context: ReportContext | None = None,
) -> dict[str, Any]:
    """Build a secret-safe presentation model for the browser report."""
    ctx = (
        report_context
        if report_context is not None
        and report_context.matches(config=config, derived=derived, validation=validation, extracted=extracted)
        else ReportContext(
            config=config,
            derived=derived,
            validation=validation,
            extracted=extracted,
            top_level_sections=top_level_sections,
        )
    )
    if detail_section is not None:
        rows = _build_detail_section(
            detail_section,
            ctx,
            include_source_commands=include_source_commands,
            source_coverage=source_coverage,
        )
        if rows is not None:
            return {"rows": rows}
    issue_index = ctx.validation_index
    version = ctx.version

    validation_rows, severity_counts = project_validation_rows(validation)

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
        service_rows=ctx.service_rows if not defer_details else ((), ()),
    )
    policy_sections = build_policy_sections(
        config,
        derived,
        issue_index,
        defer_details=defer_details,
        nat_data=ctx.policy_nat_index,
    )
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
        | {item.vdom for item in derived.services.definitions if item.vdom}
        | {item.vdom for section in REPORT_SECTIONS if section.collection is not None
           for item in collection_at(config, section.collection) if getattr(item, "vdom", None)}
    )

    evidence_summary, evidence_sections = (
        source_evidence(
            extracted,
            include_commands=include_source_commands,
            include_inventory=not defer_details,
            source_coverage=source_coverage if source_coverage is not None else ctx.source_coverage,
        )
        if extracted is not None
        else ({}, {})
    )
    meta = ctx.source_metadata
    address_kind_counts = ctx.address_kind_counts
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
            "objects": ctx.object_counts,
            "fctems_inventory": ctx.fctems_counts,
            "address_inventory": {
                "total": len(config.objects.addresses),
                "loaded": len(config.objects.addresses),
                "by_kind": address_kind_counts,
                "by_scope": dict(address_scope_counts),
                "completeness": "unknown",
            },
            "validation": {
                "issue_count": len(validation_rows),
                "severity_counts": severity_counts,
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
