"""Analysis-local inputs for FortiGate validation."""
from dataclasses import dataclass

from ..derived import DerivedViews
from ..extraction.result import ExtractionResult
from ..model.config import FortiGateConfig


@dataclass(frozen=True, slots=True)
class ValidationContext:
    config: FortiGateConfig
    derived: DerivedViews
    source_metadata: object | None
    extracted: ExtractionResult | None

    @classmethod
    def prepare(cls, config: FortiGateConfig, *, derived: DerivedViews,
                source_metadata: object | None = None,
                extracted: ExtractionResult | None = None) -> 'ValidationContext':
        if derived.transformation_context is None:
            raise ValueError('FortiGate derived views lack an analysis context')
        if derived.transformation_context.config is not config:
            raise ValueError('Derived views belong to a different FortiGate configuration')
        if extracted is not None and extracted.config is not config:
            raise ValueError('Extraction result belongs to a different FortiGate configuration')
        return cls(config, derived, source_metadata, extracted)
