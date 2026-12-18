"""Bounded revision discovery, separate from selected-revision analysis."""
from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.cisco_ftd.fmc.backup_archive import (
    BackupLimits, copy_member, index_backup, recommended_cli,
)
from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import (
    deployment_records, open_database, unpack_deployment,
)
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.collection.cisco_ftd.fmc.backup_sensor import read_sensor_inventory

_MAX_PACKAGE = 16 * 1024**2
_MAX_PACKAGES = 128
_MAX_TOTAL_COMPRESSED = 128 * 1024**2
_MAX_TOTAL_DATABASE = 512 * 1024**2


def _archived_ha_membership(evidence):
    candidate = evidence.get("device_uuid_candidate")
    if not candidate or evidence.get("identity_status") != "CANDIDATE":
        return None
    matches = []
    for record in evidence.get("ha_records", ()):
        primary = record.get("primary_uuid")
        secondary = record.get("secondary_uuids")
        if candidate != primary and (not secondary or candidate not in secondary):
            continue
        if (not primary or not secondary or primary in secondary
                or len(set(secondary)) != len(secondary)):
            return None
        matches.append((primary, tuple(sorted(secondary))))
    if len(matches) != 1:
        return None
    primary, secondary = matches[0]
    return {"primary_uuid": primary, "secondary_uuids": list(secondary)}


def _profile_database(path, key, limits):
    accounting = {}
    with open_database(path, limits) as connection:
        config = map_deployment(deployment_records(connection, accounting=accounting), *key)
    counts = {}
    for table in accounting.values():
        for kind, count in table["type_counts"].items():
            counts[kind] = counts.get(kind, 0) + count
    return {
        "profile_status": "PROFILED",
        "deployment_accounting": accounting,
        "source_objects": counts.get("NetworkObject", 0),
        "source_services": counts.get("ServiceObject", 0),
        "source_rules": counts.get("FirewallRule", 0),
        "source_interfaces": counts.get("NGFWInterface", 0),
        "mapped_objects": len(config.network_addresses) + len(config.network_groups),
        "mapped_services": len(config.protocol_port_objects) + len(config.port_object_groups),
        "mapped_rules": sum(len(policy.rules or []) for policy in config.access_control_policies),
        "mapped_interfaces": len(config.device_interfaces),
        "mapped_zones": len(config.security_zones),
        "mapped_policies": len(config.access_control_policies),
        "device_uuid_candidate": config.source_metadata["archived_device_evidence"]["device_uuid_candidate"],
        "device_identity_status": config.source_metadata["archived_device_evidence"]["identity_status"],
        "archived_ha_membership": _archived_ha_membership(config.source_metadata["archived_device_evidence"]),
        "mapping_issues": config.source_metadata["mapping_issues"],
    }


def profile_backup(path, limits=BackupLimits(), *, progress=None):
    """Inspect deployment packages during the same sequential archive scan.

    Retain only aggregate metadata; never retain every parsed model or database.
    """
    profiles = {}
    compressed_bytes = database_bytes = packages = 0

    def observe(key, member, stream):
        nonlocal compressed_bytes, database_bytes, packages
        if key in profiles:
            profiles[key] = {"profile_status": "AMBIGUOUS"}
            return
        if (member.size > _MAX_PACKAGE or packages >= _MAX_PACKAGES
                or compressed_bytes + member.size > _MAX_TOTAL_COMPRESSED
                or database_bytes >= _MAX_TOTAL_DATABASE):
            profiles[key] = {"profile_status": "LIMIT_REACHED"}
            return
        compressed_bytes += member.size
        packages += 1
        try:
            with TemporaryDirectory(prefix="fwmigrate-fmc-profile-") as directory:
                workspace = Path(directory)
                package = workspace / "deployment.tgz"
                with package.open("xb") as output:
                    copy_member(stream, output, member.size, _MAX_PACKAGE)
                database = unpack_deployment(package, workspace, limits)
                database_bytes += database.stat().st_size
                if database_bytes > _MAX_TOTAL_DATABASE:
                    profiles[key] = {"profile_status": "LIMIT_REACHED"}
                    return
                profiles[key] = _profile_database(database, key, limits)
        except CollectionError:
            profiles[key] = {"profile_status": "UNAVAILABLE"}

    catalog = index_backup(path, limits, deployment_observer=observe, progress=progress)
    sensor_inventory = read_sensor_inventory(path, limits)
    revisions = []
    for item in catalog.revisions:
        profile = profiles.get((item.archive_id, item.revision), {"profile_status": "NO_DEPLOYMENT"})
        hosts = {row["hostname"] for row in item.cli_profiles if row["hostname"]}
        hostname = next(iter(hosts)) if len(hosts) == 1 and not any(row["hostname_conflict"] for row in item.cli_profiles) else None
        candidate, method = recommended_cli(item)
        sensor = sensor_inventory.get(profile.get("device_uuid_candidate"), {})
        identity = {"device_name": sensor.get("name") or hostname,
                    "management_ip": sensor.get("management_ip"),
                    "model": sensor.get("model") or sensor.get("model_number"),
                    "firmware": sensor.get("sw_version") or sensor.get("version"),
                    "identity_source": ("SENSOR_UUID_CANDIDATE_WITH_INTERFACE_CONFLICT"
                        if sensor and profile.get("device_identity_status") == "CANDIDATE_WITH_INTERFACE_CONFLICT"
                        else "SENSOR_UUID_CANDIDATE" if sensor else "CLI_HOSTNAME_CANDIDATE" if hostname else "UNVERIFIED")}
        revisions.append({
            "archive_id": item.archive_id, "revision": item.revision,
            "has_deployment": any(member.kind == "deployment" for member in item.members),
            "has_manifest_candidate": bool(item.manifest_cli_candidate),
            "deployment_verified": False, "cli_candidates": list(item.cli_candidates),
            "hostname_candidate": hostname, "snapshot_epoch_ms": item.snapshot_epoch_ms,
            "recommended_cli": candidate, "cli_selection": method, **profile, **identity,
        })
    return catalog, revisions
