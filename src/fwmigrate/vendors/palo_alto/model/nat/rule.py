from __future__ import annotations

from ..common.base import PANNamedSourceModel
from .translation import (
    PANDestinationTranslation,
    PANDynamicDestinationTranslation,
    PANDynamicIPAndPortTranslation,
    PANDynamicIPTranslation,
    PANStaticIPTranslation,
)


class PANNATRule(PANNamedSourceModel):
    rulebase_position: str | None = None
    from_zones: list[str] | None = None
    to_zones: list[str] | None = None
    source: list[str] | None = None
    destination: list[str] | None = None
    service: str | None = None
    disabled: str | None = None
    active_active_device_binding: str | None = None
    nat_type: str | None = None
    to_interface: str | None = None
    tags: list[str] | None = None
    group_tag: str | None = None
    description: str | None = None
    source_translation: (
        PANDynamicIPAndPortTranslation
        | PANDynamicIPTranslation
        | PANStaticIPTranslation
        | None
    ) = None
    destination_translation: PANDestinationTranslation | None = None
    dynamic_destination_translation: PANDynamicDestinationTranslation | None = None
