from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANExternalList(PANNamedSourceModel):
    type: dict[str, Any] | None = None
    description: str | None = None
    url: str | None = None
    certificate_profile: str | None = None
    username: str | None = None
    password_configured: bool | None = None
    recurring: dict[str, Any] | None = None


class PANCustomURLCategory(PANNamedSourceModel):
    list_entries: list[str] | None = None
    type: str | None = None
    description: str | None = None


class PANDataPattern(PANNamedSourceModel):
    description: str | None = None
    pattern_type: dict[str, Any] | None = None


class PANCustomThreat(PANNamedSourceModel):
    threat_type: str | None = None
    threatname: str | None = None
    severity: str | None = None
    category: str | None = None
    default_action: dict[str, Any] | None = None
    comment: str | None = None


class PANDeviceObject(PANNamedSourceModel):
    description: str | None = None
    source: str | None = None
    tags: list[str] | None = None
