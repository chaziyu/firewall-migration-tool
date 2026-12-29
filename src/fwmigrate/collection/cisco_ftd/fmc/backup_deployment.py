"""Inspect selected FMC deployment SQLite databases without executing archive SQL."""
from __future__ import annotations

import gzip
import json
import sqlite3
import tarfile
import tempfile
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

from fwmigrate.collection.contracts import CollectionError
from .backup_archive import (
    BackupCatalog, BackupLimits, BackupTarInfo, BoundedReader, checked_members, copy_member,
    selected_artifacts,
)

# Only these observed types are counted by name. Unknown labels are aggregated.
_TYPES = frozenset({
    "IntrusionLayer", "IntrusionPDL",
    "NetworkObject", "ServiceObject", "CloudCategory", "AlertConfig", "FileList",
    "RuleClassification", "PKI_ExternalCA", "GeolocationConfiguration", "URLReputation", "FirewallRule", "FirewallPolicy",
    "NGFWInterface", "SecurityZone", "NGFWPolicy", "NGFWHA", "Domain",
    "PrefilterPolicy", "IdentityPolicy", "DNSPolicy", "IntrusionPolicy",
    "Snort3IntrusionPolicy", "Snort3NetworkAnalysisPolicy", "NetworkDiscovery",
    "URLObject", "VariableSet", "FilePolicy", "IdentityRealm",
    "IPListObject", "URLListObject", "DNSListObject", "SHAListObject", "PrefilterRule",
})
_TABLES = ("objects", "policies")
_MAX_ROWS = 100_000
_MAX_JSON_BYTES = 2 * 1024**2
# Native intrusion layers contain larger archived configuration trees.
# Keep a separate bound and the shared aggregate mapping budget.
_MAX_INTRUSION_LAYER_BYTES = 8 * 1024**2


def _json_limit(kind):
    return _MAX_INTRUSION_LAYER_BYTES if kind == "IntrusionLayer" else _MAX_JSON_BYTES


def unpack_deployment(package, workspace: Path, limits: BackupLimits) -> Path:
    destination = workspace / "deployment.sqlite"
    found = False
    try:
        with gzip.open(package, "rb") as compressed:
            bounded = BoundedReader(compressed, limits.selected_bytes)
            with tarfile.open(fileobj=bounded, mode="r|", tarinfo=BackupTarInfo) as archive:
                for name, member in checked_members(archive, limits):
                    if not member.isreg() or not name.lower().endswith(".db"):
                        continue
                    if found:
                        raise CollectionError("FMC deployment contains multiple database candidates.")
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise CollectionError("FMC deployment database is unreadable.")
                    with stream, destination.open("xb") as output:
                        copy_member(stream, output, member.size, limits.database_bytes)
                    found = True
            while bounded.read(1024 * 1024):
                pass
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise CollectionError("FMC deployment package is malformed.") from exc
    if not found:
        raise CollectionError("FMC deployment database is missing.")
    return destination


def _count_rows(connection: sqlite3.Connection, table: str) -> dict:
    # Table identifiers originate only from the constant allowlist, never archive data.
    schema = connection.execute(
        "SELECT type, sql FROM sqlite_schema WHERE lower(name) = ?", (table,)
    ).fetchall()
    if (len(schema) != 1 or schema[0][0] != "table"
            or not (schema[0][1] or "").lstrip().upper().startswith("CREATE TABLE")):
        return {"status": "UNAVAILABLE", "reason": "Expected ordinary table not found"}
    columns = {row[1].lower() for row in connection.execute(f"PRAGMA table_info({table})")}
    if not {"uuid", "name", "type", "data"} <= columns:
        return {"status": "UNAVAILABLE", "reason": "Unsupported table schema"}
    counts: Counter = Counter()
    valid = invalid = oversized = rows = 0
    query = (
        f"SELECT CASE WHEN length(type) <= 128 THEN type END, length(CAST(data AS BLOB)), "
        f"CASE WHEN length(CAST(data AS BLOB)) <= CASE WHEN type COLLATE BINARY = 'IntrusionLayer' "
        f"THEN ? ELSE ? END THEN data ELSE NULL END "
        f"FROM {table} LIMIT ?"
    )
    for kind, size, payload in connection.execute(query, (_MAX_INTRUSION_LAYER_BYTES, _MAX_JSON_BYTES, _MAX_ROWS + 1)):
        rows += 1
        if rows > _MAX_ROWS:
            return {"status": "PARTIAL", "reason": "Row limit exceeded", "rows_examined": rows - 1,
                    "type_counts": dict(counts), "valid_json": valid,
                    "invalid_json": invalid, "oversized_json": oversized}
        counts[kind if isinstance(kind, str) and kind in _TYPES else "Other"] += 1
        if size is not None and size > _json_limit(kind):
            oversized += 1
            continue
        try:
            if isinstance(json.loads(payload), dict):
                valid += 1
            else:
                invalid += 1
        except (TypeError, ValueError, RecursionError):
            invalid += 1
    return {"status": "PARTIAL" if invalid or oversized else "INSPECTED",
            "rows_examined": rows, "type_counts": dict(counts), "valid_json": valid,
            "invalid_json": invalid, "oversized_json": oversized}


@contextmanager
def open_database(path: Path, limits: BackupLimits = BackupLimits()):
    """Read-only SQLite connection with bounded execution; no user-supplied SQL."""
    try:
        if path.stat().st_size > limits.database_bytes:
            raise CollectionError("FMC database exceeds its byte limit.")
        with path.open("rb") as handle:
            if handle.read(16) != b"SQLite format 3\x00":
                raise CollectionError("Unsupported FMC database format.")
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            remaining = 20_000

            def budget():
                nonlocal remaining
                remaining -= 1
                return int(remaining <= 0)

            connection.set_progress_handler(budget, 1000)
            yield connection
        finally:
            connection.close()
    except (OSError, sqlite3.Error, UnicodeError) as exc:
        raise CollectionError("FMC SQLite evidence is unreadable or unsupported.") from exc


def inspect_database(path: Path, limits: BackupLimits = BackupLimits()) -> dict:
    """Return aggregate evidence only; never return arbitrary JSON, names or credentials."""
    with open_database(path, limits) as connection:
        return {table: _count_rows(connection, table) for table in _TABLES}


_MAPPED_TYPES = ("NetworkDiscovery", "NetworkObject", "ServiceObject", "CloudCategory", "AlertConfig", "FileList",
                 "IntrusionLayer", "IntrusionPDL",
    "RuleClassification", "PKI_ExternalCA", "GeolocationConfiguration", "URLReputation", "SecurityZone", "NGFWInterface",
                 "FirewallRule", "FirewallPolicy", "NGFWPolicy", "NGFWHA", "Domain",
                 "Snort3IntrusionPolicy", "IntrusionPolicy", "Snort3NetworkAnalysisPolicy",
                 "DNSPolicy", "IdentityPolicy", "PrefilterPolicy", "PrefilterRule",
                 "VariableSet", "IdentityRealm", "IPListObject", "URLListObject",
                 "DNSListObject", "URLObject", "SHAListObject")


def infer_uuid_encoding(pairs):
    """Require two distinct explicit UUID anchors and no contradictory pairs."""
    candidates = {"network", "little"}
    anchors = set()
    for row_id, payload_uuid in pairs:
        if not isinstance(row_id, bytes) or len(row_id) != 16 or not isinstance(payload_uuid, str):
            continue
        try:
            uid = UUID(payload_uuid)
        except ValueError:
            continue
        anchors.add(uid)
        candidates &= {encoding for encoding, decoded in (
            ("network", UUID(bytes=row_id)), ("little", UUID(bytes_le=row_id))
        ) if decoded == uid}
        if not candidates:
            return None
    return next(iter(candidates)) if len(anchors) >= 2 and len(candidates) == 1 else None


def _source_columns(connection, table):
    schema = connection.execute(
        "SELECT type, sql FROM sqlite_schema WHERE lower(name) = ?", (table,)
    ).fetchall()
    if (len(schema) != 1 or schema[0][0] != "table"
            or not (schema[0][1] or "").lstrip().upper().startswith("CREATE TABLE")):
        return None
    return {row[1].lower() for row in connection.execute(f"PRAGMA table_info({table})")}


def _database_uuid_encoding(connection, schemas=None):
    pairs = []
    for table in _TABLES:
        columns = _source_columns(connection, table) if schemas is None else schemas[table]
        if columns is None or not {"uuid", "type", "data"} <= columns:
            continue
        # Sample only known configuration record types with a binary UUID.
        # No raw payload is retained or exposed after the explicit UUID check.
        query = (f"SELECT uuid, data FROM {table} WHERE typeof(uuid) = 'blob' "
                 "AND length(uuid) = 16 AND length(CAST(data AS BLOB)) <= ? "
                 "AND type IN ('NetworkObject','ServiceObject','NGFWInterface','FirewallRule','FirewallPolicy','NGFWPolicy') "
                 "LIMIT 128")
        for row_id, payload in connection.execute(query, (_MAX_JSON_BYTES,)):
            try:
                value = json.loads(payload)
            except (TypeError, ValueError, RecursionError):
                continue
            if isinstance(value, dict):
                pairs.append((row_id, value.get("uuid")))
    return infer_uuid_encoding(pairs)


def auxiliary_records(connection):
    """Read bounded JSON and explicit plain-text names from known auxiliary types."""
    if not {"type", "data"} <= (_source_columns(connection, "raw_data") or set()):
        return
    known = {"device_info", "ntp", "geolocation_country_list", "device_name", "domain_name",
             "netmap_num", "ApplicationDetectors", "URLListObjectData"}
    columns = _source_columns(connection, "raw_data") or set()
    reference = "ref_id" if "ref_id" in columns else "NULL"
    query = f"""
        SELECT CASE WHEN length(CAST(type AS BLOB)) <= 128 THEN type END,
               CASE WHEN type COLLATE BINARY IN ('device_info','ntp','geolocation_country_list',
                                                 'device_name','domain_name','netmap_num','URLListObjectData')
                         AND length(CAST(data AS BLOB)) <= ? THEN data END,
               CASE WHEN type COLLATE BINARY = 'URLListObjectData'
                         AND length(CAST({reference} AS BLOB)) <= 128 THEN {reference} END
        FROM raw_data LIMIT ?
    """
    budget = 8 * 1024**2
    for index, (kind, raw, ref_id) in enumerate(connection.execute(query, (_MAX_JSON_BYTES, _MAX_ROWS + 1))):
        if index >= _MAX_ROWS:
            raise CollectionError("FMC auxiliary record limit exceeded.")
        kind = kind if kind in known else "Other"
        payload = None
        if isinstance(raw, (bytes, str)):
            budget -= len(raw.encode("utf-8")) if isinstance(raw, str) else len(raw)
            if budget < 0:
                raise CollectionError("FMC auxiliary payload limit exceeded.")
            if kind == "URLListObjectData" and isinstance(raw, str):
                yield kind, {"reference_id": ref_id if isinstance(ref_id, str) else None, "text": raw}
                continue
            try:
                payload = json.loads(raw)
            except (ValueError, RecursionError):
                if kind in {"device_name", "domain_name"} and isinstance(raw, str):
                    payload = raw
            if kind in {"device_name", "domain_name"} and isinstance(raw, str) and not isinstance(payload, str):
                payload = raw
        yield kind, payload


def application_catalog_records(connection):
    """Read bounded native application-detector text without interpreting SQL."""
    if not {"type", "data"} <= (_source_columns(connection, "raw_data") or set()):
        return
    query = ("SELECT CASE WHEN length(CAST(data AS BLOB)) <= ? THEN data END "
             "FROM raw_data WHERE type COLLATE BINARY = 'ApplicationDetectors' LIMIT ?")
    remaining = 8 * 1024**2
    for position, (value,) in enumerate(connection.execute(query, (_MAX_JSON_BYTES, 17))):
        if position >= 16:
            raise CollectionError("FMC application catalog record limit exceeded.")
        if not isinstance(value, str):
            yield None
            continue
        remaining -= len(value.encode("utf-8"))
        if remaining < 0:
            raise CollectionError("FMC application catalog byte limit exceeded.")
        yield value


def deployment_records(connection: sqlite3.Connection, *, accounting: dict | None = None,
                       kinds=None):
    """Yield bounded candidate rows to the local vendor mapper, never to the UI.

    Unknown record types are intentionally excluded. Binary UUID decoding is
    permitted only with corroborated database-local explicit UUID anchors.
    """
    total = 0
    payload_bytes = 0
    selected_types = _MAPPED_TYPES if kinds is None else tuple(kind for kind in _MAPPED_TYPES if kind in kinds)
    if not selected_types:
        raise CollectionError("FMC deployment has no selected record types.")
    schemas = {table: _source_columns(connection, table) for table in _TABLES}
    for columns in schemas.values():
        if columns is None:
            raise CollectionError("FMC deployment is missing an expected ordinary source table.")
        if not {"uuid", "name", "type", "data"} <= columns:
            raise CollectionError("FMC deployment has an unsupported source table schema.")
    encoding = _database_uuid_encoding(connection, schemas)
    for table in _TABLES:
        if accounting is not None:
            counts = Counter()
            if kinds is not None:
                # Metadata discovery needs only bounded counts, not Python rows.
                # Group the allowlisted labels; every other label is aggregated.
                known = tuple(sorted(_TYPES))
                marks = ",".join("?" for _ in known)
                query = (
                    f"SELECT kind, COUNT(*) FROM (SELECT CASE WHEN type COLLATE BINARY IN ({marks}) "
                    f"THEN type ELSE 'Other' END AS kind FROM {table} LIMIT ?) GROUP BY kind COLLATE BINARY"
                )
                for kind, count in connection.execute(query, (*known, _MAX_ROWS + 1)):
                    counts[kind] += count
            else:
                for (kind,) in connection.execute(
                    f"SELECT CASE WHEN length(type) <= 128 THEN type END FROM {table} LIMIT ?",
                    (_MAX_ROWS + 1,),
                ):
                    counts[kind if isinstance(kind, str) and kind in _TYPES else "Other"] += 1
            if sum(counts.values()) > _MAX_ROWS:
                raise CollectionError("FMC deployment exceeds the source table row limit.")
            accounting[table] = {"type_counts": dict(counts), "rows": sum(counts.values()),
                                 "candidate_rows": 0, "invalid_candidate_rows": 0,
                                 "binary_uuid_encoding": encoding or "UNVERIFIED"}
        placeholders = ",".join("?" for _ in selected_types)
        query = (
            f"SELECT CASE WHEN length(uuid) <= 128 THEN uuid END, type, "
            f"CASE WHEN length(CAST(data AS BLOB)) <= CASE WHEN type COLLATE BINARY = 'IntrusionLayer' "
            f"THEN ? ELSE ? END THEN data END "
            f"FROM {table} WHERE type IN ({placeholders}) LIMIT ?"
        )
        for row_id, kind, payload in connection.execute(
            query, (_MAX_INTRUSION_LAYER_BYTES, _MAX_JSON_BYTES, *selected_types, _MAX_ROWS + 1)
        ):
            total += 1
            if total > _MAX_ROWS:
                raise CollectionError("FMC selected deployment exceeds the mapping row limit.")
            if isinstance(payload, (str, bytes)):
                payload_bytes += len(payload.encode("utf-8")) if isinstance(payload, str) else len(payload)
                if payload_bytes > 128 * 1024**2:
                    raise CollectionError("FMC selected deployment exceeds the JSON processing limit.")
            try:
                value = json.loads(payload)
            except (TypeError, ValueError, RecursionError):
                value = None
            if accounting is not None:
                accounting[table]["candidate_rows"] += 1
                if not isinstance(value, dict):
                    accounting[table]["invalid_candidate_rows"] += 1
            if isinstance(row_id, bytes) and len(row_id) == 16 and encoding:
                row_id = str(UUID(bytes=row_id) if encoding == "network" else UUID(bytes_le=row_id))
            yield table, row_id, kind, value if isinstance(value, dict) else None


@contextmanager
def selected_deployment_database(path, catalog, archive_id, revision, limits=BackupLimits(), *, cli_member=None,
                                 metrics=None, include_snapshot=False, retained=None, checkpoint=None):
    with tempfile.TemporaryDirectory(prefix="fwmigrate-fmc-") as directory:
        workspace = Path(directory)
        with selected_artifacts(path, catalog, archive_id, revision, workspace, limits,
                                cli_member=cli_member, include_snapshot=include_snapshot, retained=retained,
                                metrics=metrics, checkpoint=checkpoint) as artifacts:
            package = artifacts.get("deployment")
            if not package:
                raise CollectionError("Selected FMC revision has no deployment package.")
            database = unpack_deployment(package, workspace, limits)
            if metrics is not None:
                metrics["selected_temporary_bytes"] = sum(
                    item.stat().st_size for item in workspace.rglob("*") if item.is_file())
            with open_database(database, limits) as connection:
                selected = (connection, artifacts.get("lina_cli"), artifacts.get("companion_db"))
                yield (*selected, artifacts.get("vms_snapshot")) if include_snapshot else selected


def inspect_revision(path: str | Path, catalog: BackupCatalog, archive_id: str,
                     revision: str, limits: BackupLimits = BackupLimits()) -> dict:
    """Inspect only one revision, with private temporary files removed on exit."""
    with tempfile.TemporaryDirectory(prefix="fwmigrate-fmc-") as directory:
        workspace = Path(directory)
        with selected_artifacts(path, catalog, archive_id, revision, workspace, limits) as artifacts:
            deployment = artifacts.get("deployment")
            companion = artifacts.get("companion_db")
            return {
                "source_format": "cisco-fmc-backup-v1",
                "archive_id": archive_id, "revision": revision,
                "configuration_state": "ARCHIVED_UNVERIFIED",
                "deployment": inspect_database(unpack_deployment(deployment, workspace, limits), limits)
                if deployment else {"status": "UNAVAILABLE"},
                "companion": inspect_database(companion, limits)
                if companion else {"status": "UNAVAILABLE"},
            }


def inspection_overrides(connection, encoding):
    """Read only revision-local override metadata, never IPS rule text or file content."""
    for table, fields in (
        ("ips_rule_overrides", ("policy_uuid", "base_policy_uuid", "gid", "sid", "rev", "rule_action")),
        ("ips_rule_group_overrides", ("policy_uuid", "group_uuid", "security_level", "group_state")),
    ):
        columns = _source_columns(connection, table)
        if not columns or not set(fields) <= columns:
            yield table, None
            continue
        projection = ", ".join(f"CASE WHEN length(CAST({key} AS BLOB)) <= 64 THEN {key} END" for key in fields)
        for index, values in enumerate(connection.execute(f"SELECT {projection} FROM {table} LIMIT ?", (_MAX_ROWS + 1,))):
            if index >= _MAX_ROWS:
                raise CollectionError("FMC intrusion overrides exceed the row limit.")
            row = dict(zip(fields, values))
            for key, value in row.items():
                if key.endswith("_uuid") and isinstance(value, bytes) and len(value) == 16:
                    row[key] = (str(UUID(bytes=value)) if encoding == "network" else
                                str(UUID(bytes_le=value)) if encoding == "little" else None)
            yield table, row
