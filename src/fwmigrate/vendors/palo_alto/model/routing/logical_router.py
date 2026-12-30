from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel, PANNestedSourceModel
from .static_route import PANStaticRoute


class PANVRF(PANNestedSourceModel):
    name: str | None = None
    interfaces: list[str] | None = None
    static_routes: list[PANStaticRoute] | None = None
    routing_protocol: dict[str, Any] | None = None


class PANLogicalRouter(PANNamedSourceModel):
    vrfs: list[PANVRF] | None = None
