from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGIKESettings(FGScopedSourceModel):
    dh_keypair_cache: str | None = None
    dh_keypair_count: int | None = None
    dh_keypair_throttle: str | None = None
    dh_mode: str | None = None
    dh_multiprocess: str | None = None
    dh_worker_count: int | None = None
    embryonic_limit: int | None = None
    dh_groups: list["FGSystemIKEDHGroup"] = Field(default_factory=list)


class FGSystemIKEDHGroup(FGScopedSourceModel):
    group: str
    keypair_cache: str | None = None
    keypair_count: int | None = None
    mode: str | None = None
