"""Top-level immutable PANTransformationResult contract."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class PANTransformationResult:
    """Unified, read-only semantic transformation result for one analysis session."""

    nat: tuple[Any, ...] = ()
    vpn: Any = None
    services: Any = None
    addresses: dict[tuple, Any] = field(default_factory=dict)
    schedules: tuple[Any, ...] = ()
    effective_values: tuple[Any, ...] = ()
    effective_value_index: dict[tuple, Any] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "effective_value_index",
            {(row.identity, row.field): row.value for row in self.effective_values},
        )


__all__ = ["PANTransformationResult"]
