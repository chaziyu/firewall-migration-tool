from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from .scope import FGSourceScope


class FGSourceModel(BaseModel):
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
    unset_fields: set[str] = Field(default_factory=set)

    def is_unset(self, cli_key: str, aliases: dict[str, str] | None = None) -> bool:
        target = (aliases or {}).get(cli_key, cli_key.replace("-", "_"))
        return any((aliases or {}).get(key, key.replace("-", "_")) == target
                   for key in self.unset_fields)


class FGScopedSourceModel(FGSourceModel):
    # Internal extraction context. Legacy constructors and wire projections stay valid.
    source_scope: FGSourceScope | None = Field(default=None, exclude=True)
    source_key: str | None = Field(default=None, exclude=True)
    source_parents: tuple[str, ...] = Field(default=(), exclude=True)
