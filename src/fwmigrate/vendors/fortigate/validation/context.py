"""Analysis-local inputs for FortiGate validation."""
from dataclasses import dataclass

from ..derived import DerivedViews, build_derived_views
from ..model.config import FortiGateConfig


@dataclass(frozen=True, slots=True)
class ValidationContext:
    config: FortiGateConfig
    derived: DerivedViews
    source_metadata: object | None

    @classmethod
    def prepare(cls, config: FortiGateConfig, *, derived: DerivedViews | None = None,
                source_metadata: object | None = None) -> 'ValidationContext':
        if derived is None:
            derived = build_derived_views(config, source_metadata=source_metadata)
        elif derived.transformation_context is not None and derived.transformation_context.config is not config:
            raise ValueError('Derived views belong to a different FortiGate configuration')
        return cls(config, derived, source_metadata)
