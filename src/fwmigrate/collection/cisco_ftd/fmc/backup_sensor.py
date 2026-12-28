"""Read bounded, known MySQL sensor dump shapes as text, never execute SQL."""
from __future__ import annotations

from ipaddress import ip_address
import re
from uuid import UUID

from .backup_archive import BackupLimits
from .backup_sql import parse_table_rows, read_outer_sql_dumps

_MAX_DUMP = 2 * 1024**2
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_. ():/+-]{0,127}")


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
    rows = parse_table_rows(
        raw,
        "sensor",
        required_columns={"uid", "name", "ip"},
        max_bytes=_MAX_DUMP,
        max_rows=4096,
    )
    result, conflicts = {}, set()
    for row in rows:
        entry = _identity(row)
        if entry is None:
            continue
        uid, metadata = entry
        if uid in result and result[uid] != metadata:
            conflicts.add(uid)
        result[uid] = metadata
    return {uid: value for uid, value in result.items() if uid not in conflicts}


def read_sensor_inventory(path, limits=BackupLimits(), *, outer_index=None):
    dumps = read_outer_sql_dumps(
        path,
        {"sensor"},
        limits,
        outer_index=outer_index,
        max_dump_bytes=_MAX_DUMP,
    )
    raw = dumps.get("sensor")
    return parse_sensor_dump(raw) if raw is not None else {}
