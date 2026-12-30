from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANQoSRule(PANNamedSourceModel):
    rulebase_position: str | None = None
    from_zones: list[str] | None = None
    to_zones: list[str] | None = None
    source: list[str] | None = None
    destination: list[str] | None = None
    source_user: list[str] | None = None
    application: list[str] | None = None
    service: list[str] | None = None
    category: list[str] | None = None
    schedule: str | None = None
    qos_class: str | None = None
    dscp_marking: dict[str, Any] | None = None
    negate_source: str | None = None
    negate_destination: str | None = None
    disabled: str | None = None
    description: str | None = None
    tags: list[str] | None = None
