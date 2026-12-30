from __future__ import annotations

from ..common.base import PANNestedSourceModel
from .ospf import PANOSPFInterface


class PANRIPConfig(PANNestedSourceModel):
    enable: str | None = None
    interfaces: list[PANOSPFInterface] | None = None
