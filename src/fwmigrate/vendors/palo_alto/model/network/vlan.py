from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANVLAN(PANNamedSourceModel):
    virtual_interface: str | None = None
    interfaces: list[str] | None = None
    mac: list[dict[str, Any]] | None = None
