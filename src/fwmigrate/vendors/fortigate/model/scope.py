from __future__ import annotations

from typing import Literal
from functools import lru_cache

from pydantic import BaseModel, ConfigDict, model_validator


class FGSourceScope(BaseModel):
    model_config = ConfigDict(frozen=True)
    kind: Literal["global", "vdom", "unknown"]
    vdom: str | None = None

    @model_validator(mode="after")
    def validate_scope(self) -> "FGSourceScope":
        if self.kind == "vdom" and not self.vdom:
            raise ValueError("VDOM scope requires a non-empty name")
        if self.kind != "vdom" and self.vdom is not None:
            raise ValueError("Only VDOM scope may have a VDOM name")
        return self


@lru_cache(maxsize=2048)
def source_scope(cli_scope: str, vdom: str | None) -> FGSourceScope:
    if cli_scope == "global" and vdom is None:
        return FGSourceScope(kind="global")
    if cli_scope == "vdom" and vdom:
        return FGSourceScope(kind="vdom", vdom=vdom)
    return FGSourceScope(kind="unknown")
