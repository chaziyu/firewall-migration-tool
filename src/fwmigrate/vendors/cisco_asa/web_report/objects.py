from __future__ import annotations

from collections import Counter
from typing import Any

from fwmigrate.source_reporting.address_presentation import project_address
from fwmigrate.source_reporting.object_relationships import cisco_asa_address_references

from ..address_semantics import asa_object_id, classify_address
from ..presentation import safe_value


def _source_group_members(item: Any) -> list[Any]:
    entries = getattr(item, "member_entries", ()) or ()
    if not entries:
        return list(getattr(item, "members", ()) or ())
    return [
        getattr(entry, "value", None) or getattr(entry, "raw", None)
        for entry in entries
    ]


def _build_inventory_rows(*, result) -> list[dict[str, Any]]:
    return [
        {
            "domain": item.domain,
            "source_path": item.source_path,
            "source_id": item.source_id,
            "status": item.status.value,
            "requires_manual_review": item.requires_manual_review,
            "notes": safe_value(item.notes),
        }
        for item in result.inventory_items
    ]


def _build_address_rows(
    *, config, derived
) -> tuple[list[dict[str, Any]], Counter, Counter]:
    incoming_refs = cisco_asa_address_references(config, derived.references)
    addr_occurrences: dict[tuple[str | None, str], int] = {}
    rows: list[dict[str, Any]] = []
    kind_counts: Counter = Counter()
    scope_counts: Counter = Counter()
    for item in config.network_objects:
        occ_key = (item.source_context, item.name)
        occ = addr_occurrences.get(occ_key, 0)
        addr_occurrences[occ_key] = occ + 1
        semantics = classify_address(item)
        obj_id = asa_object_id("network_objects", item.source_context, item.name, occ)
        kind_counts[semantics.address_kind.value] += 1
        scope_counts[item.source_context or "global"] += 1
        rows.append(
            {
                "name": item.name,
                "value": item.value,
                "type": item.type,
                "address_family": item.address_family,
                "review": [],
                "scope": item.source_context,
                **project_address(
                    vendor="cisco_asa",
                    identity=(
                        "cisco_asa",
                        item.source_context,
                        "network_objects",
                        item.name,
                        occ,
                    ),
                    name=item.name,
                    scope_id=item.source_context,
                    source_section="network_objects",
                    source_path=None,
                    source_type=item.type,
                    configured_family=item.address_family,
                    semantics=semantics,
                ),
                "incoming_references": incoming_refs.get(obj_id, []),
            }
        )
    return rows, kind_counts, scope_counts


def build_group_service_rows(config, derived):
    incoming_refs = cisco_asa_address_references(config, derived.references)

    grp_occurrences: dict[tuple[str | None, str], int] = {}
    address_group_rows = []
    for item in config.network_groups:
        occ_key = (item.source_context, item.name)
        occ = grp_occurrences.get(occ_key, 0)
        grp_occurrences[occ_key] = occ + 1
        obj_id = asa_object_id("network_groups", item.source_context, item.name, occ)
        address_group_rows.append(
            {
                "object_id": obj_id,
                "name": item.name,
                "members": _source_group_members(item),
                "address_family": item.address_family,
                "review": item.review_reasons,
                "scope": item.source_context,
                "incoming_references": incoming_refs.get(obj_id, []),
            }
        )

    svc_occurrences: dict[tuple[str | None, str], int] = {}
    service_rows = []
    for item in config.service_objects:
        occ_key = (item.source_context, item.name)
        occ = svc_occurrences.get(occ_key, 0)
        svc_occurrences[occ_key] = occ + 1
        obj_id = asa_object_id("service_objects", item.source_context, item.name, occ)
        refs = incoming_refs.get(obj_id, [])
        for port in item.ports or (None,):
            service_rows.append(
                {
                    "object_id": obj_id,
                    "name": item.name,
                    "protocol": port.protocol if port else None,
                    "port": port.destination.values
                    if port and port.destination
                    else [],
                    "source_port": port.source.values if port and port.source else None,
                    "review": item.review_reasons,
                    "scope": item.source_context,
                    "incoming_references": refs,
                }
            )

    sgrp_occurrences: dict[tuple[str | None, str], int] = {}
    service_group_rows = []
    for item in config.service_groups:
        occ_key = (item.source_context, item.name)
        occ = sgrp_occurrences.get(occ_key, 0)
        sgrp_occurrences[occ_key] = occ + 1
        obj_id = asa_object_id("service_groups", item.source_context, item.name, occ)
        service_group_rows.append(
            {
                "object_id": obj_id,
                "name": item.name,
                "members": _source_group_members(item),
                "protocol": item.protocol,
                "review": item.review_reasons,
                "scope": item.source_context,
                "incoming_references": incoming_refs.get(obj_id, []),
            }
        )
    return address_group_rows, service_rows, service_group_rows
