from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANDoSRule(PANNamedSourceModel):
    rulebase_position: str | None = None
    from_zones: list[str] | None = None
    to_zones: list[str] | None = None
    from_interfaces: list[str] | None = None
    to_interfaces: list[str] | None = None
    source: list[str] | None = None
    destination: list[str] | None = None
    source_user: list[str] | None = None
    service: list[str] | None = None
    action: dict[str, Any] | None = None
    protection: dict[str, Any] | None = None
    schedule: str | None = None
    log_setting: str | None = None
    disabled: str | None = None
    description: str | None = None
    tags: list[str] | None = None
