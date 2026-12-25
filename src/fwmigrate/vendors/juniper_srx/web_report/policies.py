from __future__ import annotations

from itertools import chain
from typing import Any

from fwmigrate.source_reporting.cell_values import match_conditions_text

from ..transform.effective_state import EffectivePathStateIndex
from .shared import _project


def _translated_addresses(action: dict[str, Any]) -> list[str]:
    if action.get("type") == "static_prefix" and action.get("prefix"):
        return [str(action["prefix"])]
    return []


def _policy_row(
    index: int,
    item: Any,
    scope: str,
    state_index: EffectivePathStateIndex,
) -> dict[str, Any]:
    policy_path = (
        ("security", "policies", "global", "policy", item.name)
        if item.policy_scope == "global"
        else (
            "security",
            "policies",
            "from-zone",
            item.from_zone,
            "to-zone",
            item.to_zone,
            "policy",
            item.name,
        )
    )
    conditions = []
    for label, values in (("Dynamic applications", item.dynamic_applications),
                          ("Identities", item.source_identities),
                          ("End-user profiles", item.source_end_user_profiles)):
        conditions.append((label, values))
    if item.scheduler_name and item.scheduler_name.lower() not in {"always", "none"}:
        conditions.append(("Schedule", item.scheduler_name))
    if item.source_address_excluded:
        conditions.append((None, "Source address exclusion"))
    if item.destination_address_excluded:
        conditions.append((None, "Destination address exclusion"))
    if item.unknown_match_conditions:
        conditions.append((None, "Unverified match conditions (see details)"))
    return {
        "match_conditions": match_conditions_text(conditions),
        "source_end_user_profiles": item.source_end_user_profiles,
        "policy_id": index,
        "name": item.name,
        "source_zones": item.from_zones or ([item.from_zone] if item.from_zone else []),
        "destination_zones": item.to_zones or ([item.to_zone] if item.to_zone else []),
        "source_addresses": item.source_addresses,
        "destination_addresses": item.destination_addresses,
        "services": [*item.applications, *item.dynamic_applications],
        "applications": item.applications,
        "dynamic_applications": item.dynamic_applications,
        "source_address_excluded": item.source_address_excluded,
        "destination_address_excluded": item.destination_address_excluded,
        "source_identities": item.source_identities,
        "log_session_init": item.log_session_init,
        "log_session_close": item.log_session_close,
        "count": item.count,
        "description": item.description,
        "application_services": item.application_services,
        "security_profile_references": _project(item.security_profile_references),
        "vpn_action": item.vpn_action,
        "vpn_reference": item.vpn_reference,
        "unknown_match_conditions": _project(item.unknown_match_conditions),
        "unknown_then_options": _project(item.unknown_then_options),
        "schedule": item.scheduler_name,
        "action": item.action,
        "policy_scope": item.policy_scope,
        "scope": scope,
        "effective_state": state_index.state(scope, policy_path),
        "provenance": _project(getattr(item, "provenance", None)),
    }


def _policy_rows(context: Any, scope: str, state_index: EffectivePathStateIndex):
    positions: dict[tuple, int] = {}
    for index, item in enumerate(chain(context.policies, context.global_policies), 1):
        key = (
            (item.policy_scope, (item.from_zones or [item.from_zone])[0], (item.to_zones or [item.to_zone])[0])
            if item.policy_scope == "zone"
            else (item.policy_scope,)
        )
        positions[key] = positions.get(key, 0) + 1
        yield {
            **_policy_row(index, item, scope, state_index),
            "rule_order": positions[key],
        }
