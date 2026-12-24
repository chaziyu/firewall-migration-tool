"""Recognize timestamps in verified PAN-OS process log formats."""

from datetime import datetime
import json
from pathlib import PurePosixPath
import re

_PROCESS_LOGS = {"ikemgr.log", "authd.log", "gpsvc.log", "routed.log", "ha_agent.log", "configd.log", "useridd.log"}
_STAMP = re.compile(r"^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d{1,6})?)"
                    r"\s*([+-]\d\d:?\d\d|Z)(?=\s|$)")


def is_process_log(path):
    return PurePosixPath(path.replace("\\", "/")).name.lower() in _PROCESS_LOGS


def process_clock(path, line):
    """Return reported wall time and offset only for recognized process records."""
    if not is_process_log(path):
        return "", ""
    text = line.lstrip()
    if PurePosixPath(path.replace("\\", "/")).name.lower() == "gpsvc.log":
        try:
            record = json.loads(text)
        except (ValueError, TypeError):
            return "", ""
        text = record.get("time", "") if isinstance(record, dict) else ""
        if not isinstance(text, str):
            return "", ""
    match = _STAMP.match(text)
    if not match:
        return "", ""
    try:
        value = datetime.fromisoformat(match[1] + match[2].replace("Z", "+00:00"))
    except ValueError:
        return "", ""
    offset = value.strftime("%z")
    return value.replace(tzinfo=None).isoformat(sep=" ", timespec="seconds"), offset[:3] + ":" + offset[3:]
