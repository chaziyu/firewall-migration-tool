"""Section renderers for FortiOS IPsec VPN phase1-interface and phase2-interface."""

from __future__ import annotations

from ..models import PlannedItem
from .cli_writer import render_item_block


def render_vpn_items(items: tuple[PlannedItem, ...], *, vdom_mode: str = "single", allow_placeholder_secret: bool = False) -> list[str]:
    lines: list[str] = []
    for item in items:
        if item.section in {"vpn ipsec phase1-interface", "vpn ipsec phase2-interface"} and item.is_candidate_renderable:
            lines.extend(render_item_block(item, vdom_mode=vdom_mode, allow_placeholder_secret=allow_placeholder_secret))
    return lines
