"""Deterministic FortiOS 7.4.6 CLI Writer (strictly presentation-only over validated PlannedItems)."""

from __future__ import annotations

import hashlib
import re

from ..design.dependencies import topological_order_items
from ..models import ASAFGMigrationPlan, PlannedItem, PlanningStatus, TargetAction, ValidationStatus
from ..options import safe_cli_text


_UNQUOTED_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_NUMERIC_KEYS = frozenset({"vlanid", "distance", "extport", "mappedport", "ike-version", "keylife-type", "keylifeseconds", "nat-port", "nat-source-vip", "arp-reply"})
_RAW_TOKEN_KEYS = frozenset({"subnet", "ip", "dst", "ip6", "start-ip", "end-ip", "startip", "endip", "extip", "remote-gw", "gateway", "tcp-portrange", "udp-portrange", "sctp-portrange"})


def fg_quote(value: str) -> str:
    safe_cli_text(value, limit=2048, allow_empty=True)
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def format_fg_setting(key: str, values: tuple[str, ...]) -> str:
    if not values:
        raise ValueError(f"Empty value list for FortiOS CLI setting '{key}'")
    safe_cli_text(key, limit=128)
    if key in _RAW_TOKEN_KEYS:
        tokens = []
        for v in values:
            safe_cli_text(v, limit=512)
            # Keep IP / mask / portrange / CIDR bare if safe, else quote
            if re.fullmatch(r"[A-Za-z0-9_.:/-]+", v):
                tokens.append(v)
            else:
                tokens.append(fg_quote(v))
        return f"    set {key} {' '.join(tokens)}"
    if len(values) == 1 and (values[0].isdigit() or values[0] in {"enable", "disable", "accept", "deny", "ipmask", "iprange", "fqdn", "static-nat", "overload", "one-to-one", "physical", "vlan", "down", "up", "all", "TCP/UDP/SCTP", "ICMP", "ICMP6", "IP", "tcp", "udp", "sctp", "static"}):
        safe_cli_text(values[0], limit=512)
        return f"    set {key} {values[0]}"
    return f"    set {key} {' '.join(fg_quote(v) for v in values)}"


def render_item_block(item: PlannedItem, *, vdom_mode: str = "single", allow_placeholder_secret: bool = False) -> list[str]:
    """Render a single validated PlannedItem into FortiOS CLI lines."""
    if not item.target_name:
        raise ValueError(f"Cannot render item '{item.item_id}' without target_name")
    if item.metadata_dict().get("missing_secret") and not allow_placeholder_secret:
        raise ValueError(f"Refusing to emit deployable CLI for '{item.item_id}' with missing secret")

    lines: list[str] = []
    is_multi = vdom_mode == "multi"
    if is_multi:
        if item.global_scope:
            lines.append("config global")
        else:
            lines.extend(("config vdom", f"edit {fg_quote(item.target_vdom)}"))

    lines.append(f"config {item.section}")
    if item.section in {"firewall policy", "firewall central-snat-map", "router static", "router static6"} and item.target_name.isdigit():
        lines.append(f"    edit {item.target_name}")
    else:
        lines.append(f"    edit {fg_quote(item.target_name)}")

    for key, values in item.settings:
        if key == "psksecret" and not allow_placeholder_secret:
            raise ValueError("Deployable CLI must never embed raw or placeholder PSK secrets")
        if key == "psksecret":
            # Never emit literal secret; only comment in candidate output
            lines.append("        # psksecret omitted (MANUAL_PSK_REQUIRED - inject securely at deployment)")
            continue
        lines.append("    " + format_fg_setting(key, values))

    lines.extend(("    next", "end"))
    if is_multi:
        lines.extend(("end",) if item.global_scope else ("next", "end"))
    return lines


def render_fortigate_cli(
    plan: ASAFGMigrationPlan,
    *,
    mode: str = "candidate",  # "candidate" | "deployable"
) -> tuple[tuple[str, ...], str]:
    """Render validated FortiOS 7.4.6 CLI lines and SHA-256 digest."""
    if mode not in {"candidate", "deployable"}:
        raise ValueError("mode must be 'candidate' or 'deployable'")

    if mode == "deployable" and not plan.deployment_ready:
        return (), hashlib.sha256(b"").hexdigest()

    try:
        ordered = topological_order_items(plan.items)
    except ValueError:
        # Cyclic dependency graph -> fail closed
        return (), hashlib.sha256(b"").hexdigest()

    # Keep section-level grouping deterministic while respecting dependencies
    section_rank = {
        "system interface": 10,
        "system zone": 15,
        "firewall address": 20,
        "firewall address6": 21,
        "firewall addrgrp": 30,
        "firewall addrgrp6": 31,
        "firewall service custom": 40,
        "firewall service group": 45,
        "firewall schedule onetime": 50,
        "firewall schedule recurring": 51,
        "firewall schedule group": 55,
        "vpn ipsec phase1-interface": 60,
        "vpn ipsec phase2-interface": 65,
        "firewall ippool": 70,
        "firewall vip": 75,
        "router static": 80,
        "router static6": 81,
        "firewall central-snat-map": 90,
        "firewall policy": 100,
    }
    ordered = tuple(
        sorted(
            ordered,
            key=lambda it: (
                section_rank.get(it.section, 999),
                it.source_order if it.source_order is not None else 10**9,
                it.item_id,
            ),
        )
    )

    lines: list[str] = []
    if mode == "candidate":
        lines.extend(
            (
                "# NOT VERIFIED FOR DEPLOYMENT - CANDIDATE FORTIOS 7.4.6 CONFIGURATION",
                f"# Source Context: {plan.scope.selected_context if plan.scope else 'unknown'} | Target VDOM: {plan.target_vdom}",
                f"# Deployment Ready: {plan.deployment_ready}",
            )
        )
    else:
        lines.extend(
            (
                "# VERIFIED FORTIOS 7.4.6 DEPLOYABLE CONFIGURATION",
                f"# Target VDOM: {plan.target_vdom} | Plan Digest: {plan.plan_digest}",
            )
        )

    for item in ordered:
        if item.target_action not in {TargetAction.CREATE, TargetAction.CONFIGURE}:
            continue
        if mode == "deployable":
            if item.planning_status is not PlanningStatus.SUPPORTED or item.validation_status is not ValidationStatus.VERIFIED:
                continue
            lines.extend(render_item_block(item, vdom_mode=plan.vdom_mode, allow_placeholder_secret=False))
        else:
            if not item.is_candidate_renderable:
                continue
            lines.extend(render_item_block(item, vdom_mode=plan.vdom_mode, allow_placeholder_secret=True))

    text = "\n".join(lines)
    return tuple(lines), hashlib.sha256(text.encode("utf-8")).hexdigest()
