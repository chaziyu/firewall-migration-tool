"""Analysis-owned context shared by FortiGate semantic transforms."""

from __future__ import annotations

from dataclasses import dataclass, field
from copy import deepcopy
from typing import Any

from ..model.config import FortiGateConfig
from ..relationships.dependencies import RelationshipContext
from ..relationships.references import ReferenceIndex
from ..relationships.topology.context import TopologyBuildContext
from .effective_values import FGEffectiveValue
from .effective_values.index import EffectiveValueIndex


@dataclass(slots=True)
class TransformationContext:
    config: FortiGateConfig
    references: ReferenceIndex
    relationships: RelationshipContext
    topology: TopologyBuildContext
    effective_values: tuple[FGEffectiveValue, ...] = ()
    effective_value_index: EffectiveValueIndex | None = None
    nat_modes: dict[str, str] = field(default_factory=dict)
    work_counts: dict[str, int] = field(default_factory=dict)
    vpn_group_ranges: dict[tuple[int, str, bool], tuple[str, ...] | None] = field(default_factory=dict, repr=False)

    def __deepcopy__(self, memo: dict[int, Any]) -> TransformationContext:
        existing = memo.get(id(self))
        if existing is not None:
            return existing
        cloned = type(self)(
            config=deepcopy(self.config, memo),
            references=deepcopy(self.references, memo),
            relationships=deepcopy(self.relationships, memo),
            topology=deepcopy(self.topology, memo),
            effective_values=deepcopy(self.effective_values, memo),
        )
        cloned.effective_value_index = EffectiveValueIndex.build(cloned.effective_values)
        cloned.work_counts = {"effective_value_index_builds": 1}
        from .nat.mode import nat_modes
        cloned.nat_modes = nat_modes(cloned.config, cloned.effective_values)
        cloned.work_counts["nat_mode_derivations"] = 1
        memo[id(self)] = cloned
        return cloned

def build_transformation_context(
    config: FortiGateConfig,
    *,
    references: ReferenceIndex,
    relationships: RelationshipContext,
    topology: TopologyBuildContext,
    effective_values: tuple[FGEffectiveValue, ...] = (),
) -> TransformationContext:
    context = TransformationContext(
        config=config,
        references=references,
        relationships=relationships,
        topology=topology,
        effective_values=effective_values,
    )
    context.effective_value_index = EffectiveValueIndex.build(effective_values)
    context.work_counts["effective_value_index_builds"] = 1
    # Import lazily: NAT transforms depend on this context type.
    from .nat.mode import nat_modes
    context.nat_modes = nat_modes(config, effective_values)
    context.work_counts["nat_mode_derivations"] = 1
    return context


__all__ = ["TransformationContext", "build_transformation_context"]
