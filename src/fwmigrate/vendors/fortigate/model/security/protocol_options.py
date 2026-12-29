from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGProtocolOptionsProtocol(FGScopedSourceModel):
    protocol: str
    ports: list[int] = Field(default_factory=list)
    status: str | None = None
    options: list[str] = Field(default_factory=list)
    inspect_all: str | None = None
    oversize_limit: int | None = None
    uncompressed_oversize_limit: int | None = None
    uncompressed_nest_limit: int | None = None
    scan_bzip2: str | None = None


class FGProtocolOptionsProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    protocols: list[FGProtocolOptionsProtocol] = Field(default_factory=list)
