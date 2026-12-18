"""Read bounded manager-level relationship evidence without executing SQL."""
from __future__ import annotations

import gzip
import re
import tarfile
from uuid import UUID

from .backup_archive import BackupLimits, BackupTarInfo, checked_members
from .backup_sensor import _COLUMN, _values
from fwmigrate.collection.contracts import CollectionError

_TABLES = {"device_policy_ref": ("policy_uuid", "device_uuid", "master_policy_uuid"),
           "active_device_policies": ("policy_uuid", "device_uuid"),
           "clustered_devices": ("primary_uuid", "member_uuid")}
_LIMIT = 2 * 1024**2


def _rows(raw, table):
    if table not in _TABLES or len(raw) > _LIMIT:
        return []
    text = raw.decode("latin1")
    create = re.search(r"^CREATE TABLE\s+\x60?" + table + r"\x60?\s*\((.*?)^\)", text, re.M | re.S | re.I)
    if not create:
        return []
    columns = _COLUMN.findall(create[1])
    if not set(_TABLES[table]) <= set(columns) or len(columns) > 128:
        return []
    insert = re.compile(r"^INSERT INTO\s+\x60?" + table + r"\x60?\s*(?:\(([^)]*)\))?\s+VALUES\s*", re.M | re.I)
    result = []
    for match in insert.finditer(text):
        names = [s.strip().strip(chr(96)) for s in match[1].split(",")] if match[1] else columns
        if not set(_TABLES[table]) <= set(names) or len(names) != len(set(names)) or len(names) > 128:
            continue
        rows = _values(text, match.end(), names)
        if rows:
            result.extend({key: row.get(key) for key in _TABLES[table]} for row in rows)
        if len(result) > 4096:
            return []
    return result


def read_manager_links(path, limits=BackupLimits()):
    result = {}
    try:
        with tarfile.open(path, "r:", tarinfo=BackupTarInfo) as archive:
            for name, member in checked_members(archive, limits):
                match = re.fullmatch(r"var/tmp/[^/]+/db\.([A-Za-z_]+)\.dump\.gz", name)
                table = match[1] if match else None
                if table not in _TABLES or not member.isreg() or member.size > _LIMIT:
                    continue
                if table in result:
                    result[table] = []
                    continue
                stream = archive.extractfile(member)
                if stream:
                    with stream, gzip.GzipFile(fileobj=stream) as compressed:
                        result[table] = _rows(compressed.read(_LIMIT + 1), table)
    except (OSError, EOFError, tarfile.TarError, CollectionError):
        return {}
    return result


def _decode(value, encoding):
    if not isinstance(value, str):
        return None
    try:
        if len(value) in (32, 36):
            return str(UUID(value))
        binary = bytes.fromhex(value[2:]) if value.startswith("0x") else value.encode("latin1")
        if len(binary) == 16:
            return str(UUID(bytes=binary) if encoding == "network" else UUID(bytes_le=binary))
    except (ValueError, UnicodeError):
        pass
    return None


def match_manager_links(links, device_ids):
    """Return candidate manager references matching explicit device UUIDs.

    These rows describe the manager backup and do not establish assignment at a
    particular archived device revision.
    """
    result = []
    for table, rows in links.items():
        for row in rows:
            matches = []
            for encoding in ("network", "little"):
                decoded = {key: _decode(value, encoding) for key, value in row.items()}
                if any(decoded.get(key) in device_ids for key in ("device_uuid", "primary_uuid", "member_uuid")):
                    matches.append(decoded)
            if matches and all(m == matches[0] for m in matches):
                result.append({"table": table, **matches[0]})
    return result


def read_revision_links(path, device_ids, limits=BackupLimits()):
    """Read explicit device-policy links from the same revision's policy.db."""
    if path is None:
        return {"status": "UNAVAILABLE"}
    from .backup_deployment import open_database

    try:
        with open_database(path, limits) as connection:
            schema = connection.execute(
                "SELECT type, sql FROM sqlite_schema WHERE upper(name)='DEVICE_POLICY_MAP'"
            ).fetchall()
            if len(schema) != 1 or schema[0][0] != "table" or not (schema[0][1] or "").upper().startswith("CREATE TABLE"):
                return {"status": "UNAVAILABLE"}
            columns = {row[1].upper() for row in connection.execute("PRAGMA table_info(DEVICE_POLICY_MAP)")}
            if not {"DEVICE_UUID", "POLICY_UUID"} <= columns:
                return {"status": "UNAVAILABLE"}
            links = []
            for device, policy in connection.execute("SELECT DEVICE_UUID, POLICY_UUID FROM DEVICE_POLICY_MAP LIMIT 100001"):
                if not isinstance(device, bytes) or len(device) != 16 or not isinstance(policy, bytes) or len(policy) != 16:
                    continue
                device_id = str(UUID(bytes=device))
                if device_id in device_ids:
                    links.append({"device_uuid": device_id, "policy_uuid": str(UUID(bytes=policy))})
            return {"status": "ARCHIVED_CANDIDATE", "links": links,
                    "scope": "REVISION_POLICY_DB", "policy_uuid_crosswalk": "UNVERIFIED"}
    except CollectionError:
        return {"status": "UNAVAILABLE"}
