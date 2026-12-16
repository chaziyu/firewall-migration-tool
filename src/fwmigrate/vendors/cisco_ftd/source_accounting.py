"""Cisco FTD CLI correlation and collection accounting."""

from typing import Any

from fwmigrate.extraction.models import ExtractionStatus, SourceSectionResult
from .cli.coverage import classify_cisco_ftd_coverage
from .cli.section_scanner import scan_cisco_ftd_sections
from .source_inventory import build_ftd_source_inventory


def source_count(config):
    return len(build_ftd_source_inventory(config))


def _count_snapshot_items(value: Any) -> int:
    if isinstance(value, list):
        return sum(1 for item in value if isinstance(item, dict))
    if isinstance(value, dict) and isinstance(value.get("items"), list):
        return sum(1 for item in value["items"] if isinstance(item, dict))
    return 0


def count_fmc_snapshot_records(payload: dict[str, Any]) -> int:
    """Independently count raw configuration records in an FMC snapshot payload."""
    total = 0
    objects = payload.get("objects")
    if isinstance(objects, dict):
        for value in objects.values():
            total += _count_snapshot_items(value)
    for policy in payload.get("access_policies") or ():
        if not isinstance(policy, dict):
            continue
        total += 1
        total += _count_snapshot_items(policy.get("rules"))
    for policy in payload.get("nat_policies") or ():
        if not isinstance(policy, dict):
            continue
        total += 1
        for key in ("manual_rules_before_auto", "auto_rules", "manual_rules_after_auto", "manual_rules"):
            total += _count_snapshot_items(policy.get(key))
    for dev in payload.get("devices") or ():
        if not isinstance(dev, dict):
            continue
        res = dev.get("resources") if isinstance(dev.get("resources"), dict) else {}
        for key in (
            "ftd_interfaces",
            "virtual_tunnel_interfaces",
            "ipv4_static_routes",
            "ipv6_static_routes",
            "dhcp_servers",
            "dhcp_relay_settings",
            "pbr_policies",
            "ecmp_zones",
            "sla_monitors",
            "virtual_routers",
        ):
            total += _count_snapshot_items(res.get(key))
    total += _count_snapshot_items(payload.get("fmc_users"))
    total += _count_snapshot_items(payload.get("fmc_roles"))
    return total


def account_fmc_snapshot(
    payload: dict[str, Any] | None,
    config: Any,
    derived: Any = None,
    *,
    inventory_count: int | None = None,
) -> tuple[list[SourceSectionResult], dict[str, Any]]:
    """Measure FMC source, parsed, extracted, unsupported, failed counts and 4 completeness dimensions."""
    raw_source_count = count_fmc_snapshot_records(payload) if isinstance(payload, dict) else source_count(config)
    if inventory_count is None:
        inventory_count = source_count(config)
    unsupported_count = len(config.native_resources) + len(config.unsupported_evidence)
    extracted_count = max(0, inventory_count - len(config.native_resources))
    failed_parts = [
        part for part in config.collection_metadata.parts
        if not part.complete or part.status in {"FAILED", "PARTIAL"}
    ]
    failed_count = len(failed_parts)
    parsed_count = raw_source_count if raw_source_count > 0 else inventory_count

    col_status = str(config.collection_metadata.status or "UNKNOWN").upper()
    if col_status == "SUCCESS" and not failed_parts:
        collection_dim = "success"
    elif col_status == "PARTIAL" or (failed_parts and extracted_count > 0):
        collection_dim = "partial"
    elif col_status == "FAILED":
        collection_dim = "failed"
    else:
        collection_dim = "unknown"

    if unsupported_count > 0 and extracted_count == 0:
        extraction_dim = "unsupported"
    elif failed_count > 0 or unsupported_count > 0:
        extraction_dim = "partial"
    elif extracted_count > 0:
        extraction_dim = "complete"
    else:
        extraction_dim = "unknown"

    device_scope = getattr(derived, "device_scope", None) if derived is not None else None
    if device_scope is not None and device_scope.devices:
        statuses = {view.applicability_status for view in device_scope.devices.values()}
        if statuses == {"applicable"} and not device_scope.unverified_assignments:
            applicability_dim = "applicable"
        elif "applicable" in statuses:
            applicability_dim = "partial"
        else:
            applicability_dim = "unknown"
    else:
        applicability_dim = "unknown"

    collection_ev = (payload or {}).get("collection_evidence") if isinstance(payload, dict) else None
    dep_ev = collection_ev.get("deployment_evidence") if isinstance(collection_ev, dict) else None
    if isinstance(dep_ev, dict) and (dep_ev.get("deployable_devices") or dep_ev.get("deployments")):
        config_state_dim = "deployment_evidence_available"
    elif config.source_metadata.get("collection", {}).get("configuration_state") == "configured":
        config_state_dim = "configured"
    else:
        config_state_dim = "unknown"

    dimensions = {
        "collection_completeness": collection_dim,
        "extraction_completeness": extraction_dim,
        "device_applicability": applicability_dim,
        "configuration_state": config_state_dim,
    }
    accounting = {
        "source_count": raw_source_count,
        "parsed_count": parsed_count,
        "extracted_count": extracted_count,
        "unsupported_count": unsupported_count,
        "failed_count": failed_count,
        "reference_issues_count": len(getattr(derived, "unresolved_references", ())) if derived is not None else 0,
    }

    section_status = (
        ExtractionStatus.UNKNOWN
        if collection_dim == "unknown" and extraction_dim == "unknown"
        else ExtractionStatus.PARTIAL
        if extraction_dim in {"partial", "unsupported"} or collection_dim in {"partial", "failed"}
        else ExtractionStatus.EXTRACTED
    )
    sections = [
        SourceSectionResult(
            path="fmc/source",
            source_context=config.source_metadata.get("domain_name"),
            status=section_status,
            object_count_source=raw_source_count,
            object_count_parsed=parsed_count,
            object_count_extracted=extracted_count,
            object_count_unsupported=unsupported_count,
            object_count_parse_error=failed_count,
        )
    ]
    return sections, {"dimensions": dimensions, "accounting": accounting}


def account_cli_sections(text, config):
    sections = scan_cisco_ftd_sections(text)
    classify_cisco_ftd_coverage(sections)
    interfaces = {item.source_attributes.get("source_line_number"): item for item in config.interfaces}
    routes = {item.source_attributes.get("source_line_number"): item for item in config.static_routes}
    management = {item.source_attributes.get("source_line_number"): item for item in config.management_settings}
    for section in sections:
        line = section.line_start
        if section.path == "interfaces":
            parsed = interfaces.get(line)
            section.object_count_parsed = int(parsed is not None)
            section.object_count_extracted = section.object_count_parsed
            if parsed is None:
                section.status = ExtractionStatus.PARSE_ERROR
                section.object_count_parse_error = 1
                section.notes.append("Interface section was not parsed into Cisco FTD source state.")
        elif section.path == "routes":
            parsed = routes.get(line)
            malformed = parsed is not None and any(
                item.get("source_name") == parsed.name and item.get("source_path") == "ftd-cli/routes"
                for item in config.unsupported_evidence
            )
            section.object_count_parsed = int(parsed is not None and not malformed)
            section.object_count_extracted = int(parsed is not None and not malformed)
            if malformed:
                section.status = ExtractionStatus.PARSE_ERROR
                section.object_count_parse_error = 1
                section.notes.append("Malformed FTD static route was preserved as source evidence.")
            elif parsed is None:
                section.status = ExtractionStatus.PARSE_ERROR
                section.object_count_parse_error = 1
                section.notes.append("Route section was not parsed into Cisco FTD source state.")
        elif section.path == "management":
            section.object_count_parsed = int(line in management)
            section.object_count_extracted = 0
        else:
            section.object_count_parsed = 0
            section.object_count_extracted = 0
    return sections


def project_collection_completeness(config, sections):
    collection = config.collection_metadata
    incomplete_fdm = config.source_plane == "fdm-rest-bundle" and any(
        not part.complete or part.status not in {"SUCCESS", "EMPTY"} for part in collection.parts)
    if config.source_plane in {"fmc-rest-bundle", "fdm-rest-bundle"} and (collection.status in {"PARTIAL", "FAILED"} or incomplete_fdm):
        sections.append(SourceSectionResult(path=f"{config.source_plane[:3]}/collection", status=ExtractionStatus.PARTIAL,
            source_context=config.source_metadata.get("domain_name"), object_count_source=len(collection.parts),
            object_count_parsed=len(collection.parts), object_count_extracted=sum(part.complete for part in collection.parts),
            collection_errors=[f"{part.name}: {part.status}" for part in collection.parts if not part.complete]))

