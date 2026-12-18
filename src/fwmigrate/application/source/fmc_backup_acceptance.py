"""Local FMC acceptance diagnostic; output contains counts and timings only."""
from __future__ import annotations

from collections import Counter
from tempfile import TemporaryFile
from time import perf_counter

from fwmigrate.collection.cisco_ftd.fmc.backup_archive import index_backup


def _memory():
    try:
        import psutil
        info = psutil.Process().memory_info()
        return {"rss_mib": round(info.rss / 1024**2, 1),
                "peak_working_set_mib": round(info.peak_wset / 1024**2, 1) if hasattr(info, "peak_wset") else None}
    except (ImportError, OSError):
        return None


def check_backup(path, archive_id, revision, *, cli_member=None, expected_groups=None,
                 expected_revisions=None):
    """Validate counts and report parity, not semantic truth or live deployment."""
    started = perf_counter()
    catalog = index_backup(path)
    checks = {
        "archive_groups": expected_groups is None or catalog.archive_group_count == expected_groups,
        "archive_revisions": expected_revisions is None or len(catalog.revisions) == expected_revisions,
    }
    result = {
        "configuration_state": "ARCHIVED_UNVERIFIED",
        "semantic_acceptance": "NOT_VERIFIED",
        "archive_bytes": catalog.archive_size,
        "archive_groups": catalog.archive_group_count,
        "revision_count": len(catalog.revisions),
        "revisions_with_deployment": sum(any(m.kind == "deployment" for m in r.members) for r in catalog.revisions),
        "revisions_with_manifest_match": sum(bool(r.manifest_cli_candidate) for r in catalog.revisions),
        "revisions_with_cli_candidate": sum(bool(r.cli_candidates) for r in catalog.revisions),
        "checks": checks,
        "seconds": {"index": round(perf_counter() - started, 3)},
        "memory": {"after_index": _memory()},
    }
    if archive_id is None:
        result["status"] = "INDEX_CHECK_PASSED" if all(checks.values()) else "CHECK_FAILED"
        return result

    from openpyxl import load_workbook
    from fwmigrate.application.source.fmc_backup import analyze_backup_revision
    from fwmigrate.vendors.cisco_ftd.source_report import CiscoFTDSourceReporter
    from fwmigrate.vendors.cisco_ftd.reporting_counts import count_nat_rules

    selected = catalog.select(archive_id, revision)
    result["selected"] = {"cli_candidate_count": len(selected.cli_candidates),
                          "manifest_candidate": bool(selected.manifest_cli_candidate)}
    t = perf_counter()
    analysis = analyze_backup_revision(path, catalog, archive_id, revision, cli_member=cli_member)
    result["seconds"]["analysis"] = round(perf_counter() - t, 3)
    result["memory"]["after_analysis"] = _memory()
    config = analysis.config
    metadata = config.source_metadata
    reporter = CiscoFTDSourceReporter()
    t = perf_counter()
    preview = reporter.build_preview(analysis)
    result["seconds"]["preview"] = round(perf_counter() - t, 3)
    counts = preview["summary"]["objects"]
    expected = {
        "Managed Objects": len(config.network_addresses),
        "Object Groups": len(config.network_groups),
        "Services": len(config.protocol_port_objects) + len(config.port_object_groups),
        "Zones": len(config.security_zones),
        "Interfaces": len(config.interfaces) + len(config.source_interfaces) + len(config.device_interfaces),
        "Routes": len(config.routes) + len(config.static_routes),
        "ACP Rules": sum(len(policy.rules or []) for policy in config.access_control_policies),
        "NAT Rules": count_nat_rules(config),
        "Source Inventory": len(analysis.inventory_items),
    }
    t = perf_counter()
    with TemporaryFile("w+b") as handle:
        reporter.export_excel(analysis, handle, collection_status="PARTIAL",
                              source_name="FMC archived revision")
        result["seconds"]["excel_write"] = round(perf_counter() - t, 3)
        handle.seek(0, 2)
        result["workbook_bytes"] = handle.tell()
        handle.seek(0)
        t = perf_counter()
        workbook = load_workbook(handle, read_only=True, data_only=True)
        try:
            # Shared report sheets reserve rows 1–3 for the title,
            # Summary navigation and column headers; records begin at row 4.
            actual = {name: sum(1 for _ in workbook[name].iter_rows(min_row=4, values_only=True))
                      for name in expected if name in workbook.sheetnames}
            checks["workbook_row_parity"] = actual == expected
            result["workbook_rows"] = {name: {"expected": count, "actual": actual.get(name)}
                                       for name, count in expected.items()}
        finally:
            workbook.close()
        result["seconds"]["excel_readback"] = round(perf_counter() - t, 3)
    checks["preview_model_parity"] = all(counts[key] == count for key, count in {
        "addresses": expected["Managed Objects"], "address_groups": expected["Object Groups"],
        "services": len(config.protocol_port_objects), "service_groups": len(config.port_object_groups),
        "interfaces": expected["Interfaces"], "routes": expected["Routes"],
        "policies": expected["ACP Rules"], "nat": expected["NAT Rules"],
    }.items())
    checks["partial_collection"] = config.collection_metadata.status == "PARTIAL"
    checks["archived_state"] = metadata.get("configuration_state") == "ARCHIVED_UNVERIFIED"
    checks["no_complete_semantic_claim"] = all(value not in {"present", "known-empty"}
                                                for value in analysis.derived.source_plane_completeness.values())
    result["preview_counts"] = counts
    result["deployment_accounting"] = metadata.get("deployment_accounting", {})
    result["mapping_issue_counts"] = metadata.get("mapping_issues", {})
    result["lina_selection"] = metadata.get("lina_evidence", {}).get("selection", "UNAVAILABLE")
    result["lina_nat_counts"] = metadata.get("lina_nat_evidence", {})
    result["validation_counts"] = dict(Counter(item.severity for item in analysis.validation.issues))
    result["semantic_coverage"] = analysis.derived.source_plane_completeness
    result["memory"]["after_export"] = _memory()
    result["seconds"]["total"] = round(perf_counter() - started, 3)
    result["status"] = "STRUCTURAL_CHECK_PASSED" if all(checks.values()) else "CHECK_FAILED"
    return result
