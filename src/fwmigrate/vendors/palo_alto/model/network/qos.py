from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANQoSInterface(PANNamedSourceModel):
    regular_traffic: dict[str, Any] | None = None
    tunnel_traffic: dict[str, Any] | None = None


class PANQoSProfile(PANNamedSourceModel):
    class_bandwidth_type: dict[str, Any] | None = None
