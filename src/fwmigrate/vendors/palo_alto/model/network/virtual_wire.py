from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANVirtualWire(PANNamedSourceModel):
    interface1: str | None = None
    interface2: str | None = None
    tag_allowed: str | None = None
    link_state_pass_through: dict[str, Any] | None = None
    multicast_firewalling: dict[str, Any] | None = None
