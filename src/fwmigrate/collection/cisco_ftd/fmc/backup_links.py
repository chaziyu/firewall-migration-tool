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
           "clustered_devices": ("primary_uuid", "member_uuid"),
           "domain_control_info": ("domain_uuid", "parent_uuid")}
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


def match_manager_links(links, device_ids, *, domain_ids=frozenset()):
    """Return candidate manager references matching explicit source UUIDs.

    These rows describe the manager backup and do not establish assignment at a
    particular archived device revision.
    """
    result = []
    for table, rows in links.items():
        for row in rows:
            matches = []
            for encoding in ("network", "little"):
                decoded = {key: _decode(value, encoding) for key, value in row.items()}
                if table == "domain_control_info":
                    fields = [key for key in ("domain_uuid", "parent_uuid") if decoded.get(key) in domain_ids]
                    if fields:
                        matches.append({**decoded, "matched_domain_fields": fields})
                    continue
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
            "status": "NO_ROWS" if not rows else "AMBIGUOUS" if len(supported) > 1 else
                      "CORROBORATED_EDGE_ENCODING" if matched else "UNVERIFIED",
            "encoding": encoding if matched else None, "matched_edges": [list(edge) for edge in sorted(matched)]}
    return info, [{"device_uuid": device, "policy_uuid": policy} for device, policy in pairs]


def _manager_policy_crosswalk(rows, device_ids, policy_ids, manager_links, sensor_ids=frozenset()):
    """Compare revision map pairs with separately scoped manager pairs."""
    valid = [(d, p) for d, p in rows if all(isinstance(v, bytes) and len(v) == 16 for v in (d, p))]
    decoded = {order: [(_decode(d, order), _decode(p, order)) for d, p in valid]
               for order in ("network", "little")}
    anchors = {order: {(d, p) for d, p in pairs if d in device_ids or p in policy_ids}
               for order, pairs in decoded.items()}
    supported = [order for order, pairs in anchors.items() if pairs]
    order = supported[0] if len(supported) == 1 else None
    if order and not any(d in device_ids for d, _ in anchors[order]) and len({p for _, p in anchors[order]
                                                                           if p in policy_ids}) < 2:
        order = None
    if not order:
        return {"status": "AMBIGUOUS" if len(supported) > 1 else "UNVERIFIED", "records": []}
    map_pairs = set(decoded[order])
    tables_by_pair = {}
    manager_orders = {}
    for table in ("device_policy_ref", "active_device_policies"):
        matches = {}
        for manager_order in ("network", "little"):
            pairs = {(_decode(row.get("device_uuid"), manager_order), _decode(row.get("policy_uuid"), manager_order))
                     for row in manager_links.get(table, ())}
            matches[manager_order] = map_pairs & pairs
        supported_orders = [key for key, pairs in matches.items() if len(pairs) >= 2]
        if not supported_orders or (len(supported_orders) > 1 and
                                     matches[supported_orders[0]] != matches[supported_orders[1]]):
            continue
        manager_order = supported_orders[0]
        manager_orders[table] = manager_order
        for pair in matches[manager_order]:
            tables_by_pair.setdefault(pair, []).append(table)
    cluster_matches = {}
    for cluster_order in ("network", "little"):
        cluster_matches[cluster_order] = {(uid, field) for row in manager_links.get("clustered_devices", ())
                                          for field in ("primary_uuid", "member_uuid")
                                          if (uid := _decode(row.get(field), cluster_order)) in sensor_ids}
    cluster_orders = [key for key, values in cluster_matches.items() if len({uid for uid, _ in values}) >= 2]
    cluster_fields = {}
    if cluster_orders and all(cluster_matches[key] == cluster_matches[cluster_orders[0]] for key in cluster_orders):
        for uid, field in cluster_matches[cluster_orders[0]]:
            cluster_fields.setdefault(uid, []).append("clustered_devices." + field)
    records = []
    for d, p in decoded[order]:
        tables = sorted(tables_by_pair.get((d, p), ()))
        sources = sorted((["sensor"] if d in sensor_ids else []) + cluster_fields.get(d, []))
        if tables or (d in sensor_ids and p in policy_ids):
            records.append({"device_uuid": d, "policy_uuid": p, "manager_tables": tables,
                            "manager_device_sources": sources, "device_observed_in_revision": d in device_ids,
                            "policy_observed_in_revision": p in policy_ids})
    status = ("MANAGER_PAIR_CANDIDATE" if any(row["manager_tables"] for row in records) else
              "MANAGER_DEVICE_ID_CANDIDATE" if records else "UNVERIFIED")
    return {"status": status,
            "map_encoding_candidate": order, "manager_encoding_candidates": manager_orders, "records": records}


def _domain_hierarchy_evidence(rows, domain_counts):
    """Cross-check native hierarchy identifiers without assuming a parent relation."""
    if len(rows) > 4096:
        return {"status": "LIMIT_EXCEEDED", "rows": len(rows)}
    records = []
    for native_id, value, parent in rows:
        decoded = {_decode(value, order) for order in ("network", "little")}
        candidates = {uid for uid in decoded if uid and domain_counts.get(uid, 0)}
        # Text UUIDs have one representation. Binary values need an ID anchor.
        uid = next(iter(candidates)) if len(candidates) == 1 else None
        if uid is None and len(decoded) == 1:
            uid = next(iter(decoded))
        count = domain_counts.get(uid, 0) if uid else 0
        parent_id = parent if type(parent) is int and -(2**63) <= parent < 2**63 else None
        parent_uuid = None
        if isinstance(parent, str) and re.fullmatch(r"-?[0-9]{1,19}", parent):
            number = int(parent)
            if -(2**63) <= number < 2**63:
                parent_id = number
        elif parent is not None:
            parent_values = {_decode(parent, order) for order in ("network", "little")}
            parent_matches = {item for item in parent_values if item and domain_counts.get(item, 0)}
            if len(parent_matches) == 1:
                parent_uuid = next(iter(parent_matches))
            elif len(parent_values) == 1:
                parent_uuid = next(iter(parent_values))
        records.append({
            "domain_id": native_id if type(native_id) is int and -(2**63) <= native_id < 2**63 else None,
            "domain_uuid": uid, "domain_definition_count": count,
            "status": "AMBIGUOUS" if len(candidates) > 1 or count > 1 else
                      "UUID_ID_CANDIDATE" if count else "NOT_OBSERVED" if uid else "UNVERIFIED",
            "parent_id": parent_id, "parent_uuid": parent_uuid,
            "parent_value_status": "NULL" if parent is None else
                                   "IDENTIFIER_CANDIDATE" if parent_id is not None or parent_uuid else "UNVERIFIED",
        })
    return {"status": "ARCHIVED_CANDIDATE", "rows": len(rows), "records": records,
            "uuid_candidate_count": sum(r["status"] == "UUID_ID_CANDIDATE" for r in records)}


def _revision_map_evidence(connection, reference_pairs, device_ids, policy_ids, explicit_pairs, domain_counts,
                           manager_links, sensor_ids):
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
            result[table]["manager_crosswalk"] = _manager_policy_crosswalk(
                rows, device_ids, policy_ids, manager_links, sensor_ids)
            continue
        if table == "DOMAIN_HIERARCHY":
            result[table] = _domain_hierarchy_evidence(rows, domain_counts)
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
            "status": "NO_ROWS" if not rows else "CORROBORATED_EDGE_ENCODING" if encoding else "UNVERIFIED",
            "rows": len(rows), "encoding": encoding,
            "matched_edges": [list(edge) for edge in sorted(matches[encoding])] if encoding else [],
        }
    return result, links


def read_revision_links(path, device_ids, limits=BackupLimits(), *, reference_pairs=frozenset(),
                        policy_ids=frozenset(), explicit_pairs=frozenset(), domain_counts=None, manager_links=None,
                        sensor_ids=frozenset()):
    """Read explicit device-policy links from the same revision's policy.db."""
    if path is None:
        return {"status": "UNAVAILABLE"}
    from .backup_deployment import open_database

    try:
        with open_database(path, limits) as connection:
            maps, links = _revision_map_evidence(connection, reference_pairs, device_ids, policy_ids,
                                                 explicit_pairs, domain_counts or {}, manager_links or {}, sensor_ids)
            if "valid_rows" not in maps["DEVICE_POLICY_MAP"]:
                return {"status": "UNAVAILABLE", "maps": maps}
            return {"status": "ARCHIVED_CANDIDATE", "links": links, "maps": maps,
                    "scope": "REVISION_POLICY_DB", "policy_uuid_crosswalk": "UNVERIFIED"}
    except CollectionError:
        return {"status": "UNAVAILABLE"}
