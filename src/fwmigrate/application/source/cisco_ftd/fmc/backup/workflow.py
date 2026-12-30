"""Local experimental backup reporting; no changes to HTTP or live collection."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
from time import perf_counter

from fwmigrate.collection.cisco_ftd.fmc.backup.archive import BackupLimits, recommended_cli, eligible_cli_member
from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import (
    auxiliary_records, deployment_records, inspection_overrides, selected_deployment_database,
)
from fwmigrate.collection.cisco_ftd.fmc.backup.identity import read_identity_inventory
from fwmigrate.collection.cisco_ftd.fmc.backup.manager_settings import read_manager_settings
from fwmigrate.collection.cisco_ftd.fmc.backup.sensor import read_sensor_inventory
from fwmigrate.collection.cisco_ftd.fmc.backup.links import (
    match_manager_links, read_manager_links, read_revision_links,
)
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import add_auxiliary_settings, map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.adapter import add_snapshot_vpn
from fwmigrate.vendors.cisco_ftd.fmc.backup.identity_sql import apply_identity_inventory
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import add_selected_lina
from fwmigrate.vendors.cisco_ftd.fmc.backup.reference_evidence import (
    account_manager_domain_links, account_revision_links,
)
from fwmigrate.vendors.cisco_ftd.source_analysis import analyze_ftd_config


def analyze_backup_revision(path, catalog, archive_id, revision, limits=BackupLimits(), *, cli_member=None,
                            retained=None, archive_metadata=None, timings=None, progress=None, checkpoint=None,
                            attach_device_inventory_candidate=False):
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
        deployment_members = [member.path for member in selected.members if member.kind == "deployment"]
        deployment_member = deployment_members[0] if len(deployment_members) == 1 else None
        accounting = {}
        from fwmigrate.vendors.cisco_ftd.fmc.backup.native_links import NativeLinkCandidates

        link_candidates = NativeLinkCandidates()
        config = map_deployment(deployment_records(connection, accounting=accounting), archive_id, revision,
                                deployment_accounting=accounting,
                                intrusion_layer_rows=deployment_records(connection, kinds={"IntrusionLayer"}),
                                link_candidates=link_candidates,
                                archive_member=deployment_member)
        from fwmigrate.vendors.cisco_ftd.fmc.backup.inspection import add_inspection_overrides
        add_inspection_overrides(config, inspection_overrides(connection, accounting["objects"]["binary_uuid_encoding"]))
        add_auxiliary_settings(config, auxiliary_records(connection))
        from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import application_catalog_records
        from fwmigrate.vendors.cisco_ftd.fmc.backup.application_catalog import project_application_catalog

        project_application_catalog(config, application_catalog_records(connection))
        add_snapshot_vpn(config, snapshot)
        mark("native_mapping_and_snapshot")
        config.set_deployment_accounting(accounting)
        evidence = config.archived_device_evidence
        if evidence is None:
            raise RuntimeError("deployment mapper omitted archived device evidence")
        device_ids = set(evidence.policy_device_uuids + evidence.interface_device_uuids)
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
        explicit_pairs = {
            (row.device_uuid, row.policy_source_id)
            for row in evidence.device_records
            if row.device_uuid and row.policy_source_id
        }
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
                                            domain_counts=Counter(
                                                row.source_id for row in evidence.domain_records if row.source_id
                                            ),
                                            manager_links=metadata_cache["manager_links"],
                                            sensor_ids=set(metadata_cache["sensor_inventory"]))
        config.set_revision_link_evidence(account_revision_links(config, link_evidence, native_paths))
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
                    device_id=evidence.device_uuid_candidate,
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
    archived_evidence = config.archived_device_evidence
    if archived_evidence is None:
        raise RuntimeError("deployment mapper omitted archived device evidence")
    sensor = metadata_cache["sensor_inventory"].get(archived_evidence.device_uuid_candidate, {})
    system = config.source_metadata.get("lina_system_evidence", {})
    hostname = system.get("hostname_candidate")
    if not hostname:
        hosts = {row["hostname"] for row in selected.cli_profiles if row.get("hostname")}
        if len(hosts) == 1 and not any(row.get("hostname_conflict") for row in selected.cli_profiles):
            hostname = next(iter(hosts))
    config.source_metadata["hostname"] = hostname
    config.source_metadata["device_name"] = sensor.get("name") or hostname
    device_uuid = archived_evidence.device_uuid_candidate
    device_rec = next((r for r in archived_evidence.device_records if r.device_uuid == device_uuid), None)
    ha_records = archived_evidence.ha_records
    ha_role = next(
        (r for r in (
            "PRIMARY" if r.primary_uuid == device_uuid else
            "SECONDARY" if device_uuid in (r.secondary_uuids or ()) else None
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
    config.set_device_identity_evidence({
        "source": "SENSOR_UUID_CANDIDATE" if sensor else "CLI_HOSTNAME_CANDIDATE" if hostname else "UNVERIFIED",
        "status": archived_evidence.identity_status,
        "management_ip": sensor.get("management_ip"), "model": sensor.get("model") or sensor.get("model_number"),
        "firmware": sensor.get("sw_version") or sensor.get("version"),
        "serial_number": (device_rec.serial_candidate if device_rec else None) or sensor.get("serial_number"),
        "ha_configured": bool(ha_records) or ha_role is not None,
        "ha_role": ha_role,
        "snort3_enabled": snort3,
    })
    device_evidence = config.archived_device_evidence
    if device_evidence is None:
        raise RuntimeError("deployment mapper omitted archived device evidence")
    device_ids = set(device_evidence.policy_device_uuids + device_evidence.interface_device_uuids)
    domain_ids = {row.source_id for row in device_evidence.domain_records if row.source_id}
    manager_references = match_manager_links(metadata_cache["manager_links"], device_ids, domain_ids=domain_ids)
    manager_evidence = config.set_manager_link_evidence({
        "scope": "MANAGER_BACKUP_UNVERIFIED_FOR_REVISION",
        "references": manager_references,
    })
    account_manager_domain_links(config, manager_evidence)
    if "manager_settings" not in metadata_cache:
        metadata_cache["manager_settings"] = read_manager_settings(path, limits, outer_index=catalog.outer_index)
    config.source_metadata["manager_configuration_evidence"] = metadata_cache["manager_settings"]
    from fwmigrate.vendors.cisco_ftd.fmc.backup.device_crosswalk import (
        device_ownership_crosswalk, revision_policy_candidates,
    )

    identity_evidence = config.device_identity_evidence
    if identity_evidence is None:
        raise RuntimeError("device identity projection was not created")
    config.set_device_identity_evidence(identity_evidence.model_copy(update={
        "ownership_crosswalk": device_ownership_crosswalk(
        device_evidence, metadata_cache["sensor_inventory"],
        config.manager_link_evidence.references,
        revision_policy_candidates(config, config.revision_link_evidence)),
    }))
    if attach_device_inventory_candidate:
        identity = config.device_identity_evidence
        identity_source = identity.source if identity else "UNVERIFIED"
        if identity_source == "SENSOR_UUID_CANDIDATE" and identity and identity.status == "CANDIDATE_WITH_INTERFACE_CONFLICT":
            identity_source = "SENSOR_UUID_CANDIDATE_WITH_INTERFACE_CONFLICT"
        config.source_metadata["device_inventory_candidate"] = {
            "device_name": config.source_metadata.get("device_name"),
            "management_ip": identity.management_ip if identity else None,
            "model": identity.model if identity else None,
            "firmware": identity.firmware if identity else None,
            "identity_source": identity_source,
            "snapshot_epoch_ms": selected.snapshot_epoch_ms,
        }
    mark("manager_metadata")
    analysis = analyze_ftd_config(config, backup_context=f"archive:{archive_id}/revision:{revision}", mark=mark)
    return replace(
        analysis,
        processing_seconds=dict(timings or {}),
        temporary_disk=dict(disk_metrics),
    )
