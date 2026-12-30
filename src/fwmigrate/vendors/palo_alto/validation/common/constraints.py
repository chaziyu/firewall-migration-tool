"""Reusable IP, port, wildcard, and schedule format constraints."""

from __future__ import annotations

from datetime import datetime
import ipaddress
import re

_PORT = re.compile(r"^(\d+)(?:\s*-\s*(\d+))?$")
_SCHEDULE_TIME_RANGE = re.compile(r"^(\d{2}:\d{2})-(\d{2}:\d{2})$")
_NON_RECURRING_RANGE = re.compile(
    r"^(\d{4}/\d{2}/\d{2}@\d{2}:\d{2})-(\d{4}/\d{2}/\d{2}@\d{2}:\d{2})$"
)


def validate_ip(value: str, *, ranges: bool = True) -> bool:
    if ranges and "-" in value:
        parts = [part.strip() for part in value.split("-")]
        if len(parts) != 2:
            return False
        try:
            start, end = (ipaddress.ip_address(part) for part in parts)
        except ValueError:
            return False
        return start.version == end.version and start <= end
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False


def validate_interface_address(value: str, version: int) -> bool:
    try:
        parsed = ipaddress.ip_interface(value)
    except ValueError:
        return False
    return parsed.version == version


def validate_schedule_time_range(value: str) -> bool:
    match = _SCHEDULE_TIME_RANGE.fullmatch(value)
    if not match:
        return False
    try:
        for item in match.groups():
            datetime.strptime(item, "%H:%M")
    except ValueError:
        return False
    return True


def validate_non_recurring_range(value: str) -> bool:
    match = _NON_RECURRING_RANGE.fullmatch(value)
    if not match:
        return False
    try:
        for item in match.groups():
            datetime.strptime(item, "%Y/%m/%d@%H:%M")
    except ValueError:
        return False
    return True


def validate_ip_wildcard(value: str) -> bool:
    if value.count("/") != 1:
        return False
    address, mask = value.split("/")
    try:
        ipaddress.IPv4Address(address)
        ipaddress.IPv4Address(mask)
        return True
    except ValueError:
        return False


def validate_ports(value: str, *, minimum: int = 1, maximum: int = 65535) -> bool:
    parts = [part.strip() for part in value.split(",")]
    if not parts or any(not part for part in parts):
        return False
    for part in parts:
        match = _PORT.fullmatch(part)
        if not match:
            return False
        start, end = int(match.group(1)), int(match.group(2) or match.group(1))
        if not minimum <= start <= maximum or not minimum <= end <= maximum or start > end:
            return False
    return True


__all__ = [
    "validate_interface_address",
    "validate_ip",
    "validate_ip_wildcard",
    "validate_non_recurring_range",
    "validate_ports",
    "validate_schedule_time_range",
]
