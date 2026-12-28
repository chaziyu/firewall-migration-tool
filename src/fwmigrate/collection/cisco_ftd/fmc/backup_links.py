"""Read bounded manager-level relationship evidence without executing SQL."""
from __future__ import annotations

from functools import lru_cache
import gzip
import re
import tarfile
from uuid import UUID

from .backup_archive import BackupLimits, outer_members
from .backup_sql import _COLUMN, _scan_values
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
        rows = _scan_values(text, match.end(), names, max_rows=4096)
        if rows:
            result.extend({key: row.get(key) for key in _TABLES[table]} for row in rows)
        if len(result) > 4096:
            return []
    return result


def read_manager_links(path, limits=BackupLimits(), *, outer_index=None):
    result = {}
    try:
        with outer_members(path, limits, outer_index) as (archive, entries):
            for name, member in entries:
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
    if encoding not in {"network", "little"} or not isinstance(value, (str, bytes)):
        return None
    try:
        if isinstance(value, str) and len(value) in (32, 36):
            return str(UUID(value))
        binary = (value if isinstance(value, bytes) else
                  bytes.fromhex(value[2:]) if value.startswith("0x") else value.encode("latin1"))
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


_REVISION_MAPS = {
    "OBJECT_OBJECT_MAP": ("CONTAINER_UUID", "CONTAINED_UUID"),
    "POLICY_OBJECT_MAP": ("POLICY_UUID", "OBJECT_UUID"),
    "CSM_POLICY_OBJECT_MAP": ("POLICY_UUID", "OBJECT_UUID"),
    "DEVICE_OBJECT_MAP": ("DEVICE_UUID", "OBJECT_UUID", "OVERRIDE_UUID"),
    "DEVICE_POLICY_MAP": ("DEVICE_UUID", "POLICY_UUID"),
    "DOMAIN_HIERARCHY": ("DOMAIN_ID", "DOMAIN_UUID", "PARENTS_ID"),
}


def _device_policy_evidence(rows, device_ids, policy_ids, explicit_pairs):
    valid = [(device, policy) for device, policy in rows
             if all(isinstance(value, bytes) and len(value) == 16 for value in (device, policy))]
    candidates = {}
    for encoding in ("network", "little"):
        candidates[encoding] = [(owner, _decode(policy, encoding))
                                for device, policy in valid if (owner := _decode(device, encoding)) in device_ids]
    supported = [key for key, pairs in candidates.items() if pairs]
    encoding = supported[0] if len(supported) == 1 else None
    pairs = candidates.get(encoding, [])
    exact = set(pairs) & explicit_pairs
    # A device match alone cannot establish the policy UUID namespace.
    matched = exact if len(exact) >= 2 else set()
    info = {"rows": len(rows), "valid_rows": len(valid), "unsupported_rows": len(rows) - len(valid),
            "duplicate_rows": len(valid) - len(set(valid)), "device_matches": len(pairs),
            "policy_candidates": sum(policy in policy_ids for _, policy in pairs),
            "explicit_pairs": len(exact), "candidate_encoding": encoding,
            "status": "AMBIGUOUS" if len(supported) > 1 else
                      "CORROBORATED_EDGE_ENCODING" if matched else "UNVERIFIED",
            "encoding": encoding if matched else None, "matched_edges": [list(edge) for edge in sorted(matched)]}
    return info, [{"device_uuid": device, "policy_uuid": policy} for device, policy in pairs]


def _revision_map_evidence(connection, reference_pairs, device_ids, policy_ids, explicit_pairs):
    links = []
    """Corroborate map encodings with explicit edges in this revision only."""
    result = {}
    # Group members frequently share an owner. Bound reuse to this revision
    # and avoid decoding targets for owners outside the explicit pair set.
    owners = {owner for owner, _ in reference_pairs}
    decode_owner = lru_cache(maxsize=512)(_decode)
    for table, columns in _REVISION_MAPS.items():
        schema = connection.execute(
            "SELECT type, sql FROM sqlite_schema WHERE upper(name)=?", (table,)
        ).fetchall()
        if len(schema) != 1 or schema[0][0] != "table" or not (schema[0][1] or "").lstrip().upper().startswith("CREATE TABLE"):
            result[table] = {"status": "UNAVAILABLE"}
            continue
        actual = {row[1].upper() for row in connection.execute(f"PRAGMA table_info({table})")}
        if not set(columns) <= actual:
            result[table] = {"status": "UNAVAILABLE"}
            continue
        # Identifiers are constants. Values longer than a UUID are never read.
        selected = ", ".join(f"CASE WHEN length({col}) <= 36 THEN {col} END" for col in columns)
        rows = connection.execute(f"SELECT {selected} FROM {table} LIMIT 100001").fetchall()
        if len(rows) > 100000:
            result[table] = {"status": "LIMIT_EXCEEDED"}
            continue
        if table == "DEVICE_POLICY_MAP":
            result[table], links = _device_policy_evidence(rows, device_ids, policy_ids, explicit_pairs)
            continue
        matches = {}
        if table in {"OBJECT_OBJECT_MAP", "POLICY_OBJECT_MAP", "CSM_POLICY_OBJECT_MAP"}:
            for encoding in ("network", "little"):
                matches[encoding] = {
                    edge for row in rows
                    if (owner := decode_owner(row[0], encoding)) in owners
                    and (edge := (owner, _decode(row[1], encoding))) in reference_pairs
                }
        supported = [encoding for encoding, edges in matches.items() if len(edges) >= 2]
        encoding = supported[0] if len(supported) == 1 else None
        result[table] = {
            "status": "CORROBORATED_EDGE_ENCODING" if encoding else "UNVERIFIED",
            "rows": len(rows), "encoding": encoding,
            "matched_edges": [list(edge) for edge in sorted(matches[encoding])] if encoding else [],
        }
    return result, links


def read_revision_links(path, device_ids, limits=BackupLimits(), *, reference_pairs=frozenset(),
                        policy_ids=frozenset(), explicit_pairs=frozenset()):
    """Read explicit device-policy links from the same revision's policy.db."""
    if path is None:
        return {"status": "UNAVAILABLE"}
    from .backup_deployment import open_database

    try:
        with open_database(path, limits) as connection:
            maps, links = _revision_map_evidence(connection, reference_pairs, device_ids, policy_ids, explicit_pairs)
            if "valid_rows" not in maps["DEVICE_POLICY_MAP"]:
                return {"status": "UNAVAILABLE", "maps": maps}
            return {"status": "ARCHIVED_CANDIDATE", "links": links, "maps": maps,
                    "scope": "REVISION_POLICY_DB", "policy_uuid_crosswalk": "UNVERIFIED"}
    except CollectionError:
        return {"status": "UNAVAILABLE"}
