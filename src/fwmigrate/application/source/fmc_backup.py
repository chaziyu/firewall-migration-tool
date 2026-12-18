"""Local experimental backup reporting; no changes to HTTP or live collection."""
from __future__ import annotations

from fwmigrate.collection.cisco_ftd.fmc.backup_archive import BackupLimits, recommended_cli, eligible_cli_member
from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import (
    deployment_records, selected_deployment_database,
)
from fwmigrate.collection.cisco_ftd.fmc.backup_sensor import read_sensor_inventory
from fwmigrate.collection.cisco_ftd.fmc.backup_links import (
    match_manager_links, read_manager_links, read_revision_links,
)
from fwmigrate.extraction.models import ExtractionStatus, SourceSectionResult
from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot import add_snapshot_vpn
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import add_selected_lina
from fwmigrate.vendors.cisco_ftd.fmc.backup.reference_evidence import account_revision_links
from fwmigrate.vendors.cisco_ftd.source_analysis import FTDSourceResult
from fwmigrate.vendors.cisco_ftd.source_inventory import build_ftd_source_inventory
from fwmigrate.vendors.cisco_ftd.validation import validate_ftd_config


def analyze_backup_revision(path, catalog, archive_id, revision, limits=BackupLimits(), *, cli_member=None):
    selected = catalog.select(archive_id, revision)
    selection = "MANUAL_UNVERIFIED"
    if cli_member == "":
        cli_member, selection = None, "STRUCTURED_ONLY"
    elif cli_member is None:
        cli_member, selection = recommended_cli(selected)
        if cli_member is None and selected.manifest_cli_candidate and any(
                member.path == selected.manifest_cli_candidate and eligible_cli_member(member, limits)
                for member in selected.members):
            # Manifest-only candidates remain experimental; do not override
            # conflicting CLI sample evidence.
            if selection != "AMBIGUOUS":
                cli_member, selection = selected.manifest_cli_candidate, "MANIFEST_CANDIDATE"
    disk_metrics = {}
    with selected_deployment_database(path, catalog, archive_id, revision, limits,
                                      cli_member=cli_member, metrics=disk_metrics, include_snapshot=True) as selected_db:
        connection, cli_path, companion_path, snapshot = selected_db
        accounting = {}
        config = map_deployment(deployment_records(connection, accounting=accounting), archive_id, revision,
                                deployment_accounting=accounting)
        add_snapshot_vpn(config, snapshot)
        config.source_metadata["deployment_accounting"] = accounting
        config.source_metadata["temporary_disk"] = disk_metrics
        evidence = config.source_metadata["archived_device_evidence"]
        device_ids = set(evidence["policy_device_uuids"] + evidence["interface_device_uuids"])
        pairs = set()
        for group in (*config.network_groups, *config.port_object_groups):
            if group.source_id:
                pairs.update((group.source_id, ref.source_id) for ref in group.members or [] if ref.source_id)
        for policy in config.access_control_policies:
            for rule in policy.rules or []:
                for field in ("source_zones", "destination_zones", "source_networks", "destination_networks",
                              "source_ports", "destination_ports"):
                    for ref in getattr(rule, field) or []:
                        if ref.source_id:
                            pairs.add((rule.source_id, ref.source_id))
                            pairs.add((policy.source_id, ref.source_id))
        link_evidence = read_revision_links(companion_path, device_ids, limits, reference_pairs=pairs)
        config.source_metadata["revision_link_evidence"] = account_revision_links(config, link_evidence)
        unsupported_count = sum(item["rows"] - item["candidate_rows"] for item in accounting.values())
        if unsupported_count:
            config.unsupported_evidence.append({"source_path": "fmc-backup/deployment",
                "reason": f"{unsupported_count} source records have types outside the experimental mapping allowlist."})
        if cli_path is not None:
            try:
                add_selected_lina(
                    config,
                    cli_path,
                    cli_member,
                    byte_limit=limits.cli_bytes,
                    selection=selection,
                    device_id=evidence.get("device_uuid_candidate"),
                )
            except CollectionError:
                if selection == "MANUAL_UNVERIFIED":
                    raise
                config.unsupported_evidence.append({
                    "source_path": "fmc-backup/lina",
                    "reason": "Automatic CLI candidate could not be parsed; structured deployment evidence retained.",
                })
    sensor = read_sensor_inventory(path, limits).get(
        config.source_metadata["archived_device_evidence"].get("device_uuid_candidate"), {})
    system = config.source_metadata.get("lina_system_evidence", {})
    hostname = system.get("hostname_candidate")
    if not hostname:
        hosts = {row["hostname"] for row in selected.cli_profiles if row.get("hostname")}
        if len(hosts) == 1 and not any(row.get("hostname_conflict") for row in selected.cli_profiles):
            hostname = next(iter(hosts))
    config.source_metadata["hostname"] = hostname
    config.source_metadata["device_name"] = sensor.get("name") or hostname
    archived_evidence = config.source_metadata["archived_device_evidence"]
    device_uuid = archived_evidence.get("device_uuid_candidate")
    device_rec = next((r for r in archived_evidence.get("device_records", ()) if r.get("device_uuid") == device_uuid), {})
    ha_records = archived_evidence.get("ha_records", ())
    ha_role = next(
        (r for r in (
            "PRIMARY" if r.get("primary_uuid") == device_uuid else "SECONDARY" if device_uuid in (r.get("secondary_uuids") or ()) else None
            for r in ha_records
        ) if r),
        None,
    ) if ha_records and device_uuid else None
    if ha_role is None:
        failover_unit = next((m.values[0].upper() for m in config.management_settings if m.setting == "failover unit" and m.values), None)
        if failover_unit in {"PRIMARY", "SECONDARY"}:
            ha_role = failover_unit
    snort3 = next(
        (True for m in config.management_settings if m.setting == "NGFWPolicy" and "isSnort3Enabled=True" in (m.values or ())),
        None,
    )
    config.source_metadata["device_identity_evidence"] = {
        "source": "SENSOR_UUID_CANDIDATE" if sensor else "CLI_HOSTNAME_CANDIDATE" if hostname else "UNVERIFIED",
        "status": archived_evidence["identity_status"],
        "management_ip": sensor.get("management_ip"), "model": sensor.get("model") or sensor.get("model_number"),
        "firmware": sensor.get("sw_version") or sensor.get("version"),
        "serial_number": device_rec.get("serial_candidate") or sensor.get("serial_number"),
        "ha_configured": bool(ha_records) or ha_role is not None,
        "ha_role": ha_role,
        "snort3_enabled": snort3,
    }
    device_evidence = config.source_metadata["archived_device_evidence"]
    device_ids = set(device_evidence["policy_device_uuids"] + device_evidence["interface_device_uuids"])
    config.source_metadata["manager_link_evidence"] = {
        "scope": "MANAGER_BACKUP_UNVERIFIED_FOR_REVISION",
        "references": match_manager_links(read_manager_links(path, limits), device_ids),
    }
    derived = build_ftd_derived_views(config)
    inventory = build_ftd_source_inventory(config)
    sections = [SourceSectionResult(
        path="fmc-backup/source", status=ExtractionStatus.PARTIAL,
        source_context=f"archive:{archive_id}/revision:{revision}",
        object_count_extracted=len(inventory),
        review_reasons=["Archived deployment subset; completeness and configuration state unverified"],
    )]
    return FTDSourceResult(config, sections, inventory, config.unsupported_evidence,
                           derived, validate_ftd_config(config, derived))
