"""Bounded revision discovery, separate from selected-revision analysis."""
from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.cisco_ftd.fmc.backup_archive import (
    BackupLimits, file_identity, index_backup, recommended_cli,
)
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
    from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import deployment_records, open_database
    from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import profile_deployment_identity

    accounting = {}
    with open_database(path, limits) as connection:
        evidence = profile_deployment_identity(
            deployment_records(connection, accounting=accounting, kinds={"NGFWPolicy", "NGFWInterface", "NGFWHA", "Domain"}),
            *key,
        )
    counts = {}
    for table in accounting.values():
        for kind, count in table["type_counts"].items():
            counts[kind] = counts.get(kind, 0) + count
    return {
        "profile_status": "PROFILED",
        "profile_scope": "METADATA_ONLY",
        "source_objects": counts.get("NetworkObject", 0),
        "source_services": counts.get("ServiceObject", 0),
        "source_rules": counts.get("FirewallRule", 0),
        "source_interfaces": counts.get("NGFWInterface", 0),
        "device_uuid_candidate": evidence["device_uuid_candidate"],
        "device_identity_status": evidence["identity_status"],
        "archived_ha_membership": _archived_ha_membership(evidence),
    }


def profile_backup(path, limits=BackupLimits(), *, progress=None, retained=None, archive_metadata=None,
                   timings=None, checkpoint=None):
    """Inspect deployment packages during the same sequential archive scan.

    Retain only aggregate metadata; never retain every parsed model or database.
    """
    from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import unpack_deployment

    profiles = {}
    compressed_bytes = database_bytes = packages = 0
    package_seconds = 0.0

    def observe(key, member, stream):
        nonlocal compressed_bytes, database_bytes, packages, package_seconds
        if checkpoint is not None:
            checkpoint()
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
        started = perf_counter()
        try:
            with TemporaryDirectory(prefix="fwmigrate-fmc-profile-") as directory:
                workspace = Path(directory)
                database = unpack_deployment(stream, workspace, limits)
                database_bytes += database.stat().st_size
                if database_bytes > _MAX_TOTAL_DATABASE:
                    profiles[key] = {"profile_status": "LIMIT_REACHED"}
                    return
                profiles[key] = _profile_database(database, key, limits)
        except CollectionError:
            profiles[key] = {"profile_status": "UNAVAILABLE"}
        finally:
            package_seconds += perf_counter() - started

    started = perf_counter()
    catalog = index_backup(path, limits, deployment_observer=observe, progress=progress, retained=retained, checkpoint=checkpoint)
    scan_seconds = perf_counter() - started
    started = perf_counter()
    if checkpoint is not None:
        checkpoint()
    sensor_inventory = read_sensor_inventory(path, limits, outer_index=catalog.outer_index)
    if file_identity(Path(path)) != catalog.file_identity:
        raise CollectionError("FMC backup changed during profiling.")
    if timings is not None:
        timings.update(archive_scan_and_profile=round(scan_seconds, 3),
                       deployment_profile_subset=round(package_seconds, 3),
                       sensor_inventory=round(perf_counter() - started, 3))
    if archive_metadata is not None:
        archive_metadata.clear()
        archive_metadata["file_identity"] = catalog.file_identity
        archive_metadata["sensor_inventory"] = sensor_inventory
    return catalog, _revision_rows(catalog, profiles, sensor_inventory)


def discover_backup(path, limits=BackupLimits(), *, progress=None, checkpoint=None):
    """Interactive intake: index members and bounded CLI prefixes, never unpack deployment databases."""
    catalog = index_backup(path, limits, progress=progress, checkpoint=checkpoint)
    return catalog, _revision_rows(catalog)


def _revision_rows(catalog, profiles=None, sensor_inventory=None):
    revisions = []
    for item in catalog.revisions:
        has_deployment = any(member.kind == "deployment" for member in item.members)
        if profiles is None:
            profile = {"profile_status": "INDEXED" if has_deployment else "NO_DEPLOYMENT",
                       "profile_scope": "CATALOG_ONLY"}
        else:
            profile = profiles.get((item.archive_id, item.revision), {"profile_status": "NO_DEPLOYMENT"})
        hosts = {row["hostname"] for row in item.cli_profiles if row["hostname"]}
        hostname = next(iter(hosts)) if len(hosts) == 1 and not any(row["hostname_conflict"] for row in item.cli_profiles) else None
        candidate, method = recommended_cli(item)
        sensor = (sensor_inventory or {}).get(profile.get("device_uuid_candidate"), {})
        identity = {"device_name": sensor.get("name") or hostname,
                    "management_ip": sensor.get("management_ip"),
                    "model": sensor.get("model") or sensor.get("model_number"),
                    "firmware": sensor.get("sw_version") or sensor.get("version"),
                    "identity_source": ("SENSOR_UUID_CANDIDATE_WITH_INTERFACE_CONFLICT"
                        if sensor and profile.get("device_identity_status") == "CANDIDATE_WITH_INTERFACE_CONFLICT"
                        else "SENSOR_UUID_CANDIDATE" if sensor else "CLI_HOSTNAME_CANDIDATE" if hostname else "UNVERIFIED")}
        revisions.append({
            "archive_id": item.archive_id, "revision": item.revision,
            "has_deployment": has_deployment,
            "has_manifest_candidate": bool(item.manifest_cli_candidate),
            "deployment_verified": False, "cli_candidates": list(item.cli_candidates),
            "hostname_candidate": hostname, "snapshot_epoch_ms": item.snapshot_epoch_ms,
            "recommended_cli": candidate, "cli_selection": method, **profile, **identity,
        })
    return revisions
