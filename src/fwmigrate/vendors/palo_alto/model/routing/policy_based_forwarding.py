from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANPolicyBasedForwardingRule(PANNamedSourceModel):
    rulebase_position: str | None = None
    from_zones: list[str] | None = None
    from_interfaces: list[str] | None = None
    source: list[str] | None = None
    destination: list[str] | None = None
    source_user: list[str] | None = None
    application: list[str] | None = None
    service: list[str] | None = None
    schedule: str | None = None
    action: str | None = None
    egress_interface: str | None = None
    nexthop_type: str | None = None
    nexthop: str | None = None
    forwarding_monitor: dict[str, Any] | None = None
    enforce_symmetric_return: dict[str, Any] | None = None
    active_active_device_binding: str | None = None
    negate_source: str | None = None
    negate_destination: str | None = None
    disabled: str | None = None
    description: str | None = None
    tags: list[str] | None = None
