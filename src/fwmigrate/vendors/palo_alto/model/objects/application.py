from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANApplicationGroup(PANNamedSourceModel):
    members: list[str] | None = None
    disable_override: str | None = None


class PANCustomApplication(PANNamedSourceModel):
    category: str | None = None
    subcategory: str | None = None
    technology: str | None = None
    risk: str | None = None
    description: str | None = None
    signature: dict[str, Any] | None = None
    default: dict[str, Any] | None = None
    tunnel_other_application: str | None = None
