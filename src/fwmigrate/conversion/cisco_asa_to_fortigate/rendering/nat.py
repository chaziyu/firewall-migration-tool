"""Section renderers for FortiOS NAT (ippool, vip, central-snat-map)."""

from __future__ import annotations

from ..models import PlannedItem
from .cli_writer import render_item_block


def render_nat_items(items: tuple[PlannedItem, ...], *, vdom_mode: str = "single") -> list[str]:
    lines: list[str] = []
    for item in items:
        if item.section in {"firewall ippool", "firewall vip", "firewall central-snat-map"} and item.is_candidate_renderable:
            lines.extend(render_item_block(item, vdom_mode=vdom_mode, allow_placeholder_secret=True))
    return lines
