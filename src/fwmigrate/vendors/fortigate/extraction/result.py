from __future__ import annotations

from dataclasses import dataclass, field

from ..model.config import FortiGateConfig
from .source_inventory import SourceObjectRecord
from .source_metadata import FortiGateSourceMetadata
from .coverage import (
    CoverageResult, TypedSourceInventory, TypedSourceIdentityIndex,
    build_typed_source_inventory, build_typed_source_identity_index, build_model_identity_index, calculate_coverage,
)
from ..model.common.source_identity import FGSourceIdentity


@dataclass(slots=True)
class ExtractionResult:
    """Result of FortiGate source extraction."""

    config: FortiGateConfig
    source_objects: tuple[SourceObjectRecord, ...] = field(
        default_factory=tuple
    )
    source_metadata: FortiGateSourceMetadata = field(
        default_factory=FortiGateSourceMetadata
    )
    typed_inventory: TypedSourceInventory = field(init=False, repr=False)
    identity_index: TypedSourceIdentityIndex = field(init=False, repr=False)
    model_identity_index: dict[int, FGSourceIdentity] = field(init=False, repr=False)
    coverage: CoverageResult = field(init=False, repr=False)

    def __post_init__(self):
        self.typed_inventory = build_typed_source_inventory(self.config)
        self.identity_index = build_typed_source_identity_index(self.typed_inventory)
        self.model_identity_index = build_model_identity_index(self.typed_inventory)
        self.coverage = calculate_coverage(self.source_objects, self.typed_inventory, self.identity_index)
