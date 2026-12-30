"""Immutable transformation context shared across all PAN-OS domain transformers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .common.normalization import is_standalone_panos_11_1


@dataclass(frozen=True, slots=True)
class PANTransformationContext:
    """Read-only context uniting extracted source state and resolved relationships."""

    config: PANOSConfig
    relationships: Any = None
    source_version: str = ""
    standalone_11_1: bool = False
    _resolutions_by_owner: dict[tuple, tuple[Any, ...]] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        grouped: dict[tuple, list[Any]] = {}
        resolutions = getattr(self.relationships, "reference_resolutions", ()) if self.relationships is not None else ()
        for item in resolutions:
            key = (
                item.owner_family,
                pan_scope_identity(item.source_scope) if item.source_scope else "<unscoped>",
                item.owner_name,
            )
            grouped.setdefault(key, []).append(item)
        object.__setattr__(
            self,
            "_resolutions_by_owner",
            {key: tuple(values) for key, values in grouped.items()},
        )

    def resolutions_for(self, owner_family: str, scope, owner_name: str | None) -> tuple[Any, ...]:
        scope_id = pan_scope_identity(scope) if scope is not None else "<unscoped>"
        return self._resolutions_by_owner.get((owner_family, scope_id, owner_name), ())

    def resolution_for_field(
        self,
        owner_family: str,
        scope,
        owner_name: str | None,
        owner_field: str,
    ) -> tuple[Any, ...]:
        return tuple(
            item
            for item in self.resolutions_for(owner_family, scope, owner_name)
            if item.owner_field == owner_field
        )

    @classmethod
    def from_config(cls, config: PANOSConfig, relationships: Any = None) -> PANTransformationContext:
        version = config.source_version or ""
        return cls(
            config=config,
            relationships=relationships,
            source_version=version,
            standalone_11_1=is_standalone_panos_11_1(version, config.scopes),
        )


__all__ = ["PANTransformationContext"]
