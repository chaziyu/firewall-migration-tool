"""Section renderers for FortiOS objects (addresses, groups, services, schedules)."""

from __future__ import annotations

from ..models import PlannedItem
from .cli_writer import render_item_block


def render_object_items(items: tuple[PlannedItem, ...], *, vdom_mode: str = "single") -> list[str]:
    sections = {
        "firewall address",
        "firewall address6",
        "firewall addrgrp",
        "firewall addrgrp6",
        "firewall service custom",
        "firewall service group",
        "firewall schedule onetime",
        "firewall schedule recurring",
        "firewall schedule group",
    }
    lines: list[str] = []
    for item in items:
        if item.section in sections and item.is_candidate_renderable:
            lines.extend(render_item_block(item, vdom_mode=vdom_mode, allow_placeholder_secret=True))
    return lines
