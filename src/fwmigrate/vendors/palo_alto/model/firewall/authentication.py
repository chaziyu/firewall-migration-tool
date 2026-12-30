from __future__ import annotations

from ..common.base import PANNamedSourceModel


class PANAuthenticationRule(PANNamedSourceModel):
    rulebase_position: str | None = None
    from_zones: list[str] | None = None
    to_zones: list[str] | None = None
    source: list[str] | None = None
    destination: list[str] | None = None
    source_user: list[str] | None = None
    service: list[str] | None = None
    category: list[str] | None = None
    source_hip: list[str] | None = None
    destination_hip: list[str] | None = None
    authentication_enforcement: str | None = None
    action: str | None = None
    timeout: str | None = None
    log_setting: str | None = None
    negate_source: str | None = None
    negate_destination: str | None = None
    disabled: str | None = None
    description: str | None = None
    tags: list[str] | None = None
