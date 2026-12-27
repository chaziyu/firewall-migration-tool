"""Deterministic sorting and SHA-256 plan digest for PAN-OS 11.1."""

from __future__ import annotations

from ..models import PlannedItem


def sort_items_deterministically(items: tuple[PlannedItem, ...]) -> tuple[PlannedItem, ...]:
    rank = {
        "interface": 10,
        "zone": 15,
        "virtual-router": 18,
        "address": 20,
        "address-group": 30,
        "service": 40,
        "service-group": 45,
        "schedule": 50,
        "ike-crypto-profile": 60,
        "ipsec-crypto-profile": 62,
        "ike-gateway": 64,
        "ipsec-tunnel": 66,
        "static-route": 70,
        "nat-rule": 80,
        "security-rule": 90,
    }
    return tuple(
        sorted(
            items,
            key=lambda i: (
                rank.get(i.section, 999),
                i.source_order if i.source_order is not None else 10**9,
                i.target_name or "",
                i.item_id,
            ),
        )
    )
