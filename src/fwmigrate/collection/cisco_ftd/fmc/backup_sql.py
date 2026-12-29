"""Shared bounded, lexical MySQL dump reader. Never executes embedded SQL."""
from __future__ import annotations

import gzip
import re
import tarfile

from fwmigrate.collection.contracts import CollectionError
from .backup_archive import BackupLimits, outer_members

_COLUMN = re.compile(r"^\s*`([A-Za-z_][A-Za-z0-9_]*)`\s+[A-Za-z]", re.M)
_VALUE = re.compile(
    r"\s*(?:'((?:\\.|''|[^'\\])*)'|(NULL|0x[0-9a-fA-F]+|[-+]?[0-9]+(?:\.[0-9]+)?))\s*",
    re.S | re.I,
)


def unescape_sql_string(value: str) -> str:
    escapes = {"0": "\0", "b": "\b", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a"}
    return re.sub(r"\\(.)|''", lambda m: escapes.get(m[1], m[1]) if m[1] is not None else "'", value)


def _scan_values(text: str, offset: int, columns: list[str], *, max_rows: int):
    """Accept only literal tuples and delimiters; discard all other syntax."""
    rows = []
    while len(rows) < max_rows:
        if offset >= len(text) or text[offset] != "(":
            return None
        offset += 1
        values = []
        for index in range(len(columns)):
            match = _VALUE.match(text, offset)
            if not match:
                return None
            values.append(
                unescape_sql_string(match[1])
                if match[1] is not None
                else None
                if match[2].upper() == "NULL"
                else match[2]
            )
            offset = match.end()
            separator = "," if index < len(columns) - 1 else ")"
            if offset >= len(text) or text[offset] != separator:
                return None
            offset += 1
        rows.append(dict(zip(columns, values)))
        while offset < len(text) and text[offset].isspace():
            offset += 1
        if offset < len(text) and text[offset] == ";":
            return rows
        if offset >= len(text) or text[offset] != ",":
            return None
        offset += 1
        while offset < len(text) and text[offset].isspace():
            offset += 1
    return None


def parse_table_rows(
    raw: bytes,
    table_name: str,
    *,
    required_columns: set[str] | frozenset[str] = frozenset(),
    max_bytes: int = 2 * 1024**2,
    max_rows: int = 4096,
    max_columns: int = 128,
    reject_nul: bool = True,
) -> list[dict[str, str | None]]:
    """Parse INSERT literal tuples for a single allowlisted table name."""
    if len(raw) > max_bytes or (reject_nul and b"\x00" in raw):
        return []
    # mysqldump can contain binary columns (e.g., domain_uuid). Preserve
    # undecodable bytes in ignored columns without rejecting the whole dump.
    text = raw.decode("utf-8", errors="surrogateescape")
    escaped = re.escape(table_name)
    create_re = re.compile(rf"^CREATE TABLE\s+`?{escaped}`?\s*\((.*?)^\)", re.M | re.S | re.I)
    insert_re = re.compile(rf"^INSERT INTO\s+`?{escaped}`?\s*(?:\(([^)]*)\))?\s+VALUES\s*", re.M | re.I)
    create = create_re.search(text)
    default_cols = _COLUMN.findall(create[1]) if create else []
    collected: list[dict[str, str | None]] = []
    for match in insert_re.finditer(text):
        columns = (
            [item.strip().strip("`") for item in match[1].split(",")]
            if match[1]
            else default_cols
        )
        if (
            not columns
            or len(columns) != len(set(columns))
            or len(columns) > max_columns
            or (required_columns and not required_columns <= set(columns))
        ):
            continue
        remaining = max_rows - len(collected)
        if remaining <= 0:
            break
        rows = _scan_values(text, match.end(), columns, max_rows=remaining)
        if rows is None:
            continue
        collected.extend(rows)
    return collected


def read_outer_sql_dumps(
    path,
    table_names: set[str] | frozenset[str],
    limits: BackupLimits = BackupLimits(),
    *,
    outer_index=None,
    max_dump_bytes: int = 2 * 1024**2,
) -> dict[str, bytes]:
    """Read allowlisted `var/tmp/<staging>/db.<table>.dump.gz` members in one pass."""
    target_re = re.compile(r"var/tmp/[^/]+/db\.([A-Za-z0-9_]+)\.dump\.gz")
    found: dict[str, list] = {}
    try:
        with outer_members(path, limits, outer_index) as (archive, entries):
            for name, member in entries:
                if not member.isreg():
                    continue
                match = target_re.fullmatch(name)
                if match and match[1] in table_names:
                    found.setdefault(match[1], []).append(member)
            payloads: dict[str, bytes] = {}
            for table, matches in found.items():
                if len(matches) != 1 or matches[0].size > max_dump_bytes:
                    continue
                stream = archive.extractfile(matches[0])
                if stream is None:
                    continue
                with stream, gzip.GzipFile(fileobj=stream) as compressed:
                    data = compressed.read(max_dump_bytes + 1)
                if len(data) <= max_dump_bytes:
                    payloads[table] = data
            return payloads
    except (OSError, EOFError, tarfile.TarError, CollectionError):
        return {}
