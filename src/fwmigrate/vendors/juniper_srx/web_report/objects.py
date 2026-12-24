from __future__ import annotations

from typing import Any

from ..transform.effective_state import EffectivePathStateIndex
from .shared import _project


def _address_row(
    item: Any,
    scope: str,
    book_name: str,
    state_index: EffectivePathStateIndex,
) -> dict[str, Any]:
    prefix = item.prefix
    return {
        "name": item.name,
        "value": prefix
        or item.fqdn
        or (
            f"{item.range_start} - {item.range_end}"
            if item.range_start and item.range_end
            else item.range_start
        )
        or item.wildcard,
        "type": item.type,
        "prefix": prefix,
        "fqdn": item.fqdn,
        "range_start": item.range_start,
        "range_end": item.range_end,
        "wildcard": item.wildcard,
        "address_family": "IPv6"
        if ":" in (prefix or item.range_start or item.wildcard or "")
        else "IPv4"
        if (prefix or item.range_start or item.wildcard)
        else None,
        "zone": item.zone,
        "description": item.description,
        "scope": scope,
        "address_book": book_name,
        "effective_state": state_index.state(
            scope,
            ("security", "address-book", book_name, "address", item.name),
        ),
        "provenance": _project(getattr(item, "provenance", None)),
    }


def _address_group_row(
    item: Any,
    scope: str,
    book_name: str,
    state_index: EffectivePathStateIndex,
) -> dict[str, Any]:
    return {
        "name": item.name,
        "members": [member.name for member in item.members],
        "member_types": [
            {"name": member.name, "type": member.member_type} for member in item.members
        ],
        "description": item.description,
        "address_family": None,
        "exclude_members": [],
        "scope": scope,
        "address_book": book_name,
        "zone": item.zone,
        "effective_state": state_index.state(
            scope,
            ("security", "address-book", book_name, "address-set", item.name),
        ),
        "provenance": _project(getattr(item, "provenance", None)),
    }
