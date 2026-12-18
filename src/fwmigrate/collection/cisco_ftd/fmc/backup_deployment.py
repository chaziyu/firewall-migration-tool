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

from fwmigrate.collection.contracts import CollectionError
from .backup_archive import (
    BackupCatalog, BackupLimits, BackupTarInfo, BoundedReader, checked_members, copy_member,
    selected_artifacts,
)

# Only these observed types are counted by name. Unknown labels are aggregated.
_TYPES = frozenset({
    "NetworkObject", "ServiceObject", "FirewallRule", "FirewallPolicy",
    "NGFWInterface", "SecurityZone", "NGFWPolicy", "NGFWHA", "Domain",
    "PrefilterPolicy", "IdentityPolicy", "DNSPolicy", "IntrusionPolicy",
    "Snort3IntrusionPolicy", "Snort3NetworkAnalysisPolicy", "NetworkDiscovery",
    "URLObject", "VariableSet", "FilePolicy", "IdentityRealm",
})
_TABLES = ("objects", "policies")
_MAX_ROWS = 100_000
_MAX_JSON_BYTES = 2 * 1024**2


def unpack_deployment(package: Path, workspace: Path, limits: BackupLimits) -> Path:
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
        f"CASE WHEN length(CAST(data AS BLOB)) <= ? THEN data ELSE NULL END "
        f"FROM {table} LIMIT ?"
    )
    for kind, size, payload in connection.execute(query, (_MAX_JSON_BYTES, _MAX_ROWS + 1)):
        rows += 1
        if rows > _MAX_ROWS:
            return {"status": "PARTIAL", "reason": "Row limit exceeded", "rows_examined": rows - 1,
                    "type_counts": dict(counts), "valid_json": valid,
                    "invalid_json": invalid, "oversized_json": oversized}
        counts[kind if isinstance(kind, str) and kind in _TYPES else "Other"] += 1
        if size is not None and size > _MAX_JSON_BYTES:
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


_MAPPED_TYPES = ("NetworkObject", "ServiceObject", "SecurityZone", "NGFWInterface",
                 "FirewallRule", "FirewallPolicy", "NGFWPolicy", "NGFWHA", "Domain")


def deployment_records(connection: sqlite3.Connection, *, accounting: dict | None = None):
    """Yield bounded candidate rows to the local vendor mapper, never to the UI.

    Unknown record types are intentionally excluded; their counts are reported by
    inspect_database. Binary UUID byte order is not inferred here.
    """
    total = 0
    payload_bytes = 0
    for table in _TABLES:
        schema = connection.execute(
            "SELECT type, sql FROM sqlite_schema WHERE lower(name) = ?", (table,)
        ).fetchall()
        if (len(schema) != 1 or schema[0][0] != "table"
                or not (schema[0][1] or "").lstrip().upper().startswith("CREATE TABLE")):
            raise CollectionError("FMC deployment is missing an expected ordinary source table.")
        columns = {row[1].lower() for row in connection.execute(f"PRAGMA table_info({table})")}
        if not {"uuid", "name", "type", "data"} <= columns:
            raise CollectionError("FMC deployment has an unsupported source table schema.")
        if accounting is not None:
            counts = Counter()
            for (kind,) in connection.execute(
                f"SELECT CASE WHEN length(type) <= 128 THEN type END FROM {table} LIMIT ?",
                (_MAX_ROWS + 1,),
            ):
                counts[kind if isinstance(kind, str) and kind in _TYPES else "Other"] += 1
            if sum(counts.values()) > _MAX_ROWS:
                raise CollectionError("FMC deployment exceeds the source table row limit.")
            accounting[table] = {"type_counts": dict(counts), "rows": sum(counts.values()),
                                 "candidate_rows": 0, "invalid_candidate_rows": 0}
        placeholders = ",".join("?" for _ in _MAPPED_TYPES)
        query = (
            f"SELECT CASE WHEN length(uuid) <= 128 THEN uuid END, type, "
            f"CASE WHEN length(CAST(data AS BLOB)) <= ? THEN data END "
            f"FROM {table} WHERE type IN ({placeholders}) LIMIT ?"
        )
        for row_id, kind, payload in connection.execute(
            query, (_MAX_JSON_BYTES, *_MAPPED_TYPES, _MAX_ROWS + 1)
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
            yield table, row_id, kind, value if isinstance(value, dict) else None


@contextmanager
def selected_deployment_database(path, catalog, archive_id, revision, limits=BackupLimits(), *, cli_member=None):
    with tempfile.TemporaryDirectory(prefix="fwmigrate-fmc-") as directory:
        workspace = Path(directory)
        with selected_artifacts(path, catalog, archive_id, revision, workspace, limits,
                                cli_member=cli_member) as artifacts:
            package = artifacts.get("deployment")
            if not package:
                raise CollectionError("Selected FMC revision has no deployment package.")
            database = unpack_deployment(package, workspace, limits)
            with open_database(database, limits) as connection:
                yield connection, artifacts.get("lina_cli")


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
