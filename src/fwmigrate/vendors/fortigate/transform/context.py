"""Analysis-owned context shared by FortiGate semantic transforms."""

from __future__ import annotations

from dataclasses import dataclass, field
from copy import deepcopy
from typing import Any, Callable, Hashable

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
    max_memo_entries: int = 64
    _memo: dict[tuple[str, Hashable], Any] = field(default_factory=dict, repr=False)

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
            max_memo_entries=self.max_memo_entries,
        )
        cloned.effective_value_index = EffectiveValueIndex.build(
            cloned.effective_values,
            config=cloned.config,
            relationships=cloned.relationships,
        )
        cloned.work_counts = {"effective_value_index_builds": 1}
        from .nat.mode import nat_modes
        cloned.nat_modes = nat_modes(cloned.config, cloned.effective_values)
        cloned.work_counts["nat_mode_derivations"] = 1
        memo[id(self)] = cloned
        return cloned

    def memoized(self, feature: str, key: Hashable, builder: Callable[[], Any]) -> Any:
        memo_key = (feature, key)
        if memo_key in self._memo:
            self.work_counts["memo_hits"] = self.work_counts.get("memo_hits", 0) + 1
            return self._memo[memo_key]
        self.work_counts["memo_misses"] = self.work_counts.get("memo_misses", 0) + 1
        value = builder()
        self.work_counts[f"memo_builds:{feature}"] = self.work_counts.get(f"memo_builds:{feature}", 0) + 1
        if self.max_memo_entries > 0:
            if len(self._memo) >= self.max_memo_entries:
                self._memo.pop(next(iter(self._memo)))
            self._memo[memo_key] = value
        return value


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
    context.effective_value_index = EffectiveValueIndex.build(
        effective_values,
        config=config,
        relationships=relationships,
    )
    context.work_counts["effective_value_index_builds"] = 1
    # Import lazily: NAT transforms depend on this context type.
    from .nat.mode import nat_modes
    context.nat_modes = nat_modes(config, effective_values)
    context.work_counts["nat_mode_derivations"] = 1
    return context


__all__ = ["TransformationContext", "build_transformation_context"]
