"""Unified ConversionAdapter for Check Point -> FortiGate 7.4.6."""

from __future__ import annotations

from typing import Any, Mapping

from ..checkpoint_adapter import run_checkpoint_adapter
from ..contracts import ConversionCapability, PairConversionOutcome
from .application.workflow import PAIR
from .capabilities import CAPABILITIES
from .models import CPFGFinding
from .options import CPFGMigrationOptions
from .planner import CheckPointToFortiGatePlanner
from .rendering.fortigate import FGCLIRenderer


class CheckPointToFortiGateAdapter:
    pair_id = "checkpoint_to_fortigate"
    source_vendor = "checkpoint"
    target_vendor = "fortigate"
    target_version = "7.4.6"
    converter_version = "1"

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        return CAPABILITIES

    def convert(
        self,
        analysis: Any,
        *,
        source_digest: str,
        scope: str,
        target_settings: Mapping[str, Any],
        mappings: Mapping[str, Any],
        selected_keys: frozenset[str] | None = None,
        unit_cache: Any | None = None,
        dirty_families: frozenset[str] | None = None,
    ) -> PairConversionOutcome:
        return run_checkpoint_adapter(
            analysis,
            source_digest=source_digest,
            scope=scope,
            target_settings=target_settings,
            mappings=mappings,
            selected_keys=selected_keys,
            options_type=CPFGMigrationOptions,
            planner=CheckPointToFortiGatePlanner,
            finding_type=CPFGFinding,
            renderer=FGCLIRenderer,
            pair=PAIR,
        )


__all__ = ["CheckPointToFortiGateAdapter"]
