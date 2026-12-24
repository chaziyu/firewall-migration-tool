"""Read bounded, known MySQL sensor dump shapes as text, never execute SQL."""
from __future__ import annotations

import gzip
import re
import tarfile
from ipaddress import ip_address
from uuid import UUID

from fwmigrate.collection.contracts import CollectionError
from .backup_archive import BackupTarInfo, checked_members, BackupLimits

_MAX_DUMP = 2 * 1024**2
_CREATE = re.compile(r"^CREATE TABLE\s+\x60?sensor\x60?\s*\((.*?)^\)", re.M | re.S | re.I)
_COLUMN = re.compile(r"^\s*\x60([A-Za-z_][A-Za-z0-9_]*)\x60\s+[A-Za-z]", re.M)
_INSERT = re.compile(r"^INSERT INTO\s+\x60?sensor\x60?\s*(?:\(([^)]*)\))?\s+VALUES\s*", re.M | re.I)
_VALUE = re.compile(r"\s*(?:'((?:\\.|''|[^'\\])*)'|(NULL|0x[0-9a-fA-F]+|[-+]?[0-9]+(?:\.[0-9]+)?))\s*", re.S | re.I)
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_. ():/+-]{0,127}")


def _unescape(value):
    escapes = {"0": "\0", "b": "\b", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a"}
    return re.sub(r"\\(.)|''", lambda m: escapes.get(m[1], m[1]) if m[1] is not None else "'", value)


def _values(text, offset, columns):
    """Accept only literal tuples and delimiters; discard all other syntax."""
    rows = []
    while len(rows) < 4096:
        if offset >= len(text) or text[offset] != "(":
            return None
        offset += 1
        values = []
        for index in range(len(columns)):
            match = _VALUE.match(text, offset)
            if not match:
                return None
            values.append(_unescape(match[1]) if match[1] is not None else
                          None if match[2].upper() == "NULL" else match[2])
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


def _identity(row):
    try:
        uid = str(UUID(row.get("uid") or ""))
    except ValueError:
        return None
    result = {}
    for key in ("name", "model", "model_number", "version", "sw_version"):
        value = row.get(key)
        if isinstance(value, str) and _LABEL.fullmatch(value):
            result[key] = value
    # Some FMC sensor dumps append a comma to a single address. Accept that
    # form only. Multiple addresses do not identify one management endpoint.
    address = (row.get("ip") or "").strip()
    if address.endswith(","):
        address = address[:-1].strip()
    try:
        result["management_ip"] = str(ip_address(address))
    except ValueError:
        pass
    return uid, result


def parse_sensor_dump(raw):
    if len(raw) > _MAX_DUMP or b"\x00" in raw:
        return {}
    # mysqldump can contain binary columns (notably domain_uuid). Preserve
    # undecodable bytes in ignored columns without rejecting the whole dump.
    text = raw.decode("utf-8", errors="surrogateescape")
    create = _CREATE.search(text)
    default = _COLUMN.findall(create[1]) if create else []
    result, conflicts = {}, set()
    for match in _INSERT.finditer(text):
        columns = [item.strip().strip(chr(96)) for item in match[1].split(",")] if match[1] else default
        if not {"uid", "name", "ip"} <= set(columns) or len(columns) != len(set(columns)) or len(columns) > 128:
            continue
        rows = _values(text, match.end(), columns)
        if rows is None:
            continue
        for row in rows:
            entry = _identity(row)
            if entry is None:
                continue
            uid, metadata = entry
            if uid in result and result[uid] != metadata:
                conflicts.add(uid)
            result[uid] = metadata
    return {uid: value for uid, value in result.items() if uid not in conflicts}


def read_sensor_inventory(path, limits=BackupLimits()):
    try:
        with tarfile.open(path, "r:", tarinfo=BackupTarInfo, stream=True) as archive:
            matches = [member for name, member in checked_members(archive, limits)
                       if member.isreg() and re.fullmatch(r"var/tmp/[^/]+/db\.sensor\.dump\.gz", name)]
            if len(matches) != 1 or matches[0].size > _MAX_DUMP:
                return {}
            stream = archive.extractfile(matches[0])
            if stream is None:
                return {}
            with stream, gzip.GzipFile(fileobj=stream) as compressed:
                return parse_sensor_dump(compressed.read(_MAX_DUMP + 1))
    except (OSError, EOFError, tarfile.TarError, CollectionError):
        return {}
