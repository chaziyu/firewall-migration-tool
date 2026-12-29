from __future__ import annotations

from dataclasses import dataclass

from .scope import FGSourceScope


@dataclass(frozen=True, slots=True)
class FGSourceIdentity:
    scope: FGSourceScope
    source_path: str
    object_name: str | None
    parent_objects: tuple[str, ...] = ()
