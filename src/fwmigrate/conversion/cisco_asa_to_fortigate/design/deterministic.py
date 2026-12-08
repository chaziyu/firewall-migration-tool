"""Deterministic plan digest and stable canonical sorting."""

from __future__ import annotations

from dataclasses import replace

from ..models import ASAFGMigrationPlan, PlannedItem, stable_digest


def compute_plan_digest(plan: ASAFGMigrationPlan) -> str:
    payload = {
        "source_vendor": plan.source_vendor,
        "target_vendor": plan.target_vendor,
        "target_version": plan.target_version,
        "target_vdom": plan.target_vdom,
        "vdom_mode": plan.vdom_mode,
        "scope": plan.scope.to_dict() if plan.scope else None,
        "items": [item.to_dict() for item in plan.items],
        "decisions": [d.to_dict() for d in plan.decisions],
        "findings": list(plan.findings),
        "target_requirements": plan.target_requirements,
    }
    return stable_digest(payload)


def finalize_deterministic_plan(plan: ASAFGMigrationPlan) -> ASAFGMigrationPlan:
    digest = compute_plan_digest(plan)
    return replace(plan, plan_digest=digest)


def sort_items_deterministically(items: tuple[PlannedItem, ...]) -> tuple[PlannedItem, ...]:
    section_priority = {
        "system interface": 10,
        "system zone": 15,
        "firewall address": 20,
        "firewall address6": 21,
        "firewall service custom": 30,
        "firewall schedule onetime": 40,
        "firewall schedule recurring": 41,
        "firewall addrgrp": 50,
        "firewall addrgrp6": 51,
        "firewall service group": 55,
        "firewall schedule group": 58,
        "vpn ipsec phase1-interface": 60,
        "vpn ipsec phase2-interface": 65,
        "firewall ippool": 70,
        "firewall vip": 75,
        "router static": 80,
        "firewall central-snat-map": 90,
        "firewall policy": 100,
    }
    return tuple(
        sorted(
            items,
            key=lambda item: (
                section_priority.get(item.section, 999),
                item.source_order if item.source_order is not None else 10**9,
                item.target_name or "",
                item.item_id,
            ),
        )
    )
