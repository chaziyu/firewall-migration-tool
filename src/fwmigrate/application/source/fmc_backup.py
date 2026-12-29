"""Local experimental backup reporting; no changes to HTTP or live collection."""
from __future__ import annotations

from collections import Counter
from time import perf_counter

from fwmigrate.collection.cisco_ftd.fmc.backup_archive import BackupLimits, recommended_cli, eligible_cli_member
from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import (
    auxiliary_records, deployment_records, inspection_overrides, selected_deployment_database,
)
from fwmigrate.collection.cisco_ftd.fmc.backup_identity import read_identity_inventory
from fwmigrate.collection.cisco_ftd.fmc.backup_manager_settings import read_manager_settings
from fwmigrate.collection.cisco_ftd.fmc.backup_sensor import read_sensor_inventory
from fwmigrate.collection.cisco_ftd.fmc.backup_links import (
    match_manager_links, read_manager_links, read_revision_links,
)
from fwmigrate.extraction.models import ExtractionStatus, SourceSectionResult
from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import add_auxiliary_settings, map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot import add_snapshot_vpn
from fwmigrate.vendors.cisco_ftd.fmc.backup.identity_sql import apply_identity_inventory
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import add_selected_lina
from fwmigrate.vendors.cisco_ftd.fmc.backup.reference_evidence import (
    account_manager_domain_links, account_revision_links,
)
from fwmigrate.vendors.cisco_ftd.source_analysis import FTDSourceResult
from fwmigrate.vendors.cisco_ftd.source_inventory import build_ftd_source_inventory
from fwmigrate.vendors.cisco_ftd.validation import validate_ftd_config


def analyze_backup_revision(path, catalog, archive_id, revision, limits=BackupLimits(), *, cli_member=None,
                            retained=None, archive_metadata=None, timings=None, progress=None, checkpoint=None):
    started = perf_counter()

    def mark(stage):
        nonlocal started
        now = perf_counter()
        if timings is not None:
            timings[stage] = round(now - started, 3)
        started = now
        if progress is not None:
            progress(stage, None)
        if checkpoint is not None:
            checkpoint()

    metadata_cache = archive_metadata if archive_metadata is not None else {}
    if metadata_cache.get("file_identity") != catalog.file_identity:
        metadata_cache.clear()
        metadata_cache["file_identity"] = catalog.file_identity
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
                                      cli_member=cli_member, metrics=disk_metrics, include_snapshot=True,
                                      retained=retained, checkpoint=checkpoint) as selected_db:
        mark("selected_artifacts_and_database")
        connection, cli_path, companion_path, snapshot = selected_db
        accounting = {}
        from fwmigrate.vendors.cisco_ftd.fmc.backup.native_links import NativeLinkCandidates

        link_candidates = NativeLinkCandidates()
        config = map_deployment(deployment_records(connection, accounting=accounting), archive_id, revision,
                                deployment_accounting=accounting,
                                intrusion_layer_rows=deployment_records(connection, kinds={"IntrusionLayer"}),
                                link_candidates=link_candidates)
        from fwmigrate.vendors.cisco_ftd.fmc.backup.inspection import add_inspection_overrides
        add_inspection_overrides(config, inspection_overrides(connection, accounting["objects"]["binary_uuid_encoding"]))
        add_auxiliary_settings(config, auxiliary_records(connection))
        from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import application_catalog_records
        from fwmigrate.vendors.cisco_ftd.fmc.backup.application_catalog import project_application_catalog

        project_application_catalog(config, application_catalog_records(connection))
        add_snapshot_vpn(config, snapshot)
        mark("native_mapping_and_snapshot")
        config.source_metadata["deployment_accounting"] = accounting
        config.source_metadata["temporary_disk"] = disk_metrics
        evidence = config.source_metadata["archived_device_evidence"]
        device_ids = set(evidence["policy_device_uuids"] + evidence["interface_device_uuids"])
        native_paths = link_candidates.paths()
        pairs = set(native_paths)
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
        explicit_pairs = {(row["device_uuid"], row["policy_source_id"]) for row in evidence["device_records"]
                          if row["device_uuid"] and row["policy_source_id"]}
        policy_ids = {policy for _, policy in explicit_pairs}
        for policies in (config.access_control_policies, config.intrusion_policies, config.dns_policies,
                         config.prefilter_policies, config.network_analysis_policies, config.identity_policies,
                         config.file_policies, config.decryption_policies):
            policy_ids.update(policy.source_id for policy in policies if policy.source_id)
        if "manager_links" not in metadata_cache:
            metadata_cache["manager_links"] = read_manager_links(path, limits, outer_index=catalog.outer_index)
        if "sensor_inventory" not in metadata_cache:
            metadata_cache["sensor_inventory"] = read_sensor_inventory(path, limits, outer_index=catalog.outer_index)
        link_evidence = read_revision_links(companion_path, device_ids, limits, reference_pairs=pairs,
                                            policy_ids=policy_ids, explicit_pairs=explicit_pairs,
                                            domain_counts=Counter(row["source_id"] for row in evidence["domain_records"]
                                                                  if row.get("source_id")),
                                            manager_links=metadata_cache["manager_links"],
                                            sensor_ids=set(metadata_cache["sensor_inventory"]))
        config.source_metadata["revision_link_evidence"] = account_revision_links(config, link_evidence, native_paths)
        mark("revision_links")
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
    mark("lina_and_cleanup")
    if "identity_inventory" not in metadata_cache:
        metadata_cache["identity_inventory"] = read_identity_inventory(path, limits, outer_index=catalog.outer_index)
    apply_identity_inventory(config, metadata_cache["identity_inventory"])
    sensor = metadata_cache["sensor_inventory"].get(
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
    domain_ids = {row["source_id"] for row in device_evidence["domain_records"] if row.get("source_id")}
    manager_references = match_manager_links(metadata_cache["manager_links"], device_ids, domain_ids=domain_ids)
    config.source_metadata["manager_link_evidence"] = {
        "scope": "MANAGER_BACKUP_UNVERIFIED_FOR_REVISION",
        "references": manager_references,
    }
    account_manager_domain_links(config, manager_references)
    if "manager_settings" not in metadata_cache:
        metadata_cache["manager_settings"] = read_manager_settings(path, limits, outer_index=catalog.outer_index)
    config.source_metadata["manager_configuration_evidence"] = metadata_cache["manager_settings"]
    from fwmigrate.vendors.cisco_ftd.fmc.backup.device_crosswalk import (
        device_ownership_crosswalk, revision_policy_candidates,
    )

    config.source_metadata["device_identity_evidence"]["ownership_crosswalk"] = device_ownership_crosswalk(
        device_evidence, metadata_cache["sensor_inventory"],
        config.source_metadata["manager_link_evidence"]["references"],
        revision_policy_candidates(config, config.source_metadata["revision_link_evidence"]))
    mark("manager_metadata")
    derived = build_ftd_derived_views(config)
    mark("derived_views")
    inventory = build_ftd_source_inventory(config)
    sections = [SourceSectionResult(
        path="fmc-backup/source", status=ExtractionStatus.PARTIAL,
        source_context=f"archive:{archive_id}/revision:{revision}",
        object_count_extracted=len(inventory),
        review_reasons=["Archived deployment subset; completeness and configuration state unverified"],
    )]
    result = FTDSourceResult(config, sections, inventory, config.unsupported_evidence,
                             derived, validate_ftd_config(config, derived))
    mark("inventory_and_validation")
    return result
