"""Deterministic PAN-OS 11.1 .set CLI Writer (presentation-only over validated PlannedItems)."""

from __future__ import annotations

import hashlib
import re

from ..design.dependencies import topological_order_items
from ..models import ASAPAMigrationPlan, PlannedItem, PlanningStatus, TargetAction, ValidationStatus
from ..options import safe_pan_text

_VSYS_SECTIONS = frozenset(
    {
        "address",
        "address-group",
        "service",
        "service-group",
        "schedule",
        "zone",
        "security-rule",
        "nat-rule",
    }
)


def pan_token(value: str) -> str:
    safe_pan_text(value, limit=2048, allow_empty=True)
    if re.fullmatch(r"[A-Za-z0-9_./:@+-]+", value):
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _serialize_set_path(tokens: tuple[str, ...], *, target_vsys: str, is_vsys_path: bool) -> str:
    if is_vsys_path:
        full = ("set", "vsys", target_vsys, *tokens)
    elif tokens and tokens[0] == "import":
        full = ("set", "vsys", target_vsys, *tokens)
    else:
        full = ("set", *tokens)
    return " ".join(pan_token(t) for t in full)


def render_pan_item(item: PlannedItem, *, allow_placeholder_secret: bool = False) -> list[str]:
    if item.metadata_dict().get("missing_secret") and not allow_placeholder_secret:
        raise ValueError(f"Refusing to emit deployable PAN-OS `.set` for '{item.item_id}' with missing secret")
    lines: list[str] = []
    is_vsys = item.section in _VSYS_SECTIONS
    for path in item.set_paths:
        if "pre-shared-key" in path:
            if not allow_placeholder_secret:
                raise ValueError("Deployable `.set` must never emit raw or placeholder PSK secrets")
            lines.append(f"# pre-shared-key for {item.target_name} omitted (MANUAL_PSK_REQUIRED)")
            continue
        lines.append(_serialize_set_path(path, target_vsys=item.target_vsys, is_vsys_path=is_vsys))
    return lines


def render_pan_set(
    plan: ASAPAMigrationPlan,
    *,
    mode: str = "candidate",
) -> tuple[tuple[str, ...], str]:
    if mode not in {"candidate", "deployable"}:
        raise ValueError("mode must be 'candidate' or 'deployable'")
    if mode == "deployable" and not plan.deployment_ready:
        return (), hashlib.sha256(b"").hexdigest()
    try:
        ordered = topological_order_items(plan.items)
    except ValueError:
        return (), hashlib.sha256(b"").hexdigest()

    rank = {
        "interface": 10,
        "zone": 15,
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
    ordered = tuple(
        sorted(
            ordered,
            key=lambda i: (rank.get(i.section, 999), i.source_order if i.source_order is not None else 10**9, i.item_id),
        )
    )

    lines: list[str] = []
    if mode == "candidate":
        lines.extend(
            (
                "# NOT VERIFIED FOR DEPLOYMENT - CANDIDATE PAN-OS 11.1 CONFIGURATION",
                f"# Source Context: {plan.scope.selected_context if plan.scope else 'unknown'} | Target VSYS: {plan.target_vsys} | VR: {plan.virtual_router}",
                f"# Deployment Ready: {plan.deployment_ready}",
            )
        )
    else:
        lines.extend(
            (
                "# VERIFIED PAN-OS 11.1 DEPLOYABLE CONFIGURATION",
                f"# Target VSYS: {plan.target_vsys} | Plan Digest: {plan.plan_digest}",
            )
        )

    for item in ordered:
        if item.target_action not in {TargetAction.CREATE, TargetAction.CONFIGURE}:
            continue
        if mode == "deployable":
            if item.planning_status is not PlanningStatus.SUPPORTED or item.validation_status is not ValidationStatus.VERIFIED:
                continue
            lines.extend(render_pan_item(item, allow_placeholder_secret=False))
        else:
            if not item.is_candidate_renderable:
                continue
            lines.extend(render_pan_item(item, allow_placeholder_secret=True))

    text = "\n".join(lines)
    return tuple(lines), hashlib.sha256(text.encode("utf-8")).hexdigest()
