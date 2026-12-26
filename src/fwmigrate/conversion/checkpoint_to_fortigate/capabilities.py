"""Executable capability provider for Check Point -> FortiGate 7.4.6."""

from __future__ import annotations

from typing import Any, Mapping

from ..checkpoint_provider import finalize_checkpoint_units, make_checkpoint_handler
from ..contracts import AssembledOutput, ConversionCapability, UnitResult
from .options import CPFGMigrationOptions
from .planner import CheckPointToFortiGatePlanner
from .rendering.fortigate import FGCLIRenderer

FULL = frozenset({"full"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})

CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability("addresses", "network_objects", "Check Point hosts, networks, ranges and groups", handler=make_checkpoint_handler("addresses", options_type=CPFGMigrationOptions, planner_cls=CheckPointToFortiGatePlanner), cache_boundary="atomic_group", scopes=FULL_ADDR, global_mapping_keys=("domain", "policy_package", "target_vdom"), display_name="Network Objects"),
    ConversionCapability("services", "service_objects", "Check Point TCP/UDP/ICMP services and groups", handler=make_checkpoint_handler("services", options_type=CPFGMigrationOptions, planner_cls=CheckPointToFortiGatePlanner), cache_boundary="atomic_group", scopes=FULL_SVC, global_mapping_keys=("domain", "policy_package", "target_vdom"), display_name="Service Objects"),
    ConversionCapability("policies", "access_layers", "Ordered Check Point access layer rules and NAT", handler=make_checkpoint_handler("policies", options_type=CPFGMigrationOptions, planner_cls=CheckPointToFortiGatePlanner), required_mappings=("policy_package", "access_layer", "target_vdom"), dependencies=("addresses", "services"), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("domain", "policy_package", "access_layer", "target_vdom"), display_name="Access Policies & NAT"),
)


class CheckPointToFortiGateProvider:
    pair_id = "checkpoint_to_fortigate"
    source_vendor = "checkpoint"
    target_vendor = "fortigate"
    target_version = "7.4.6"
    converter_version = "2"

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        return CAPABILITIES

    def finalize(
        self,
        unit_results: Mapping[str, UnitResult],
        *,
        analysis: Any,
        source_digest: str,
        scope: str,
        target_settings: Mapping[str, Any],
        mappings: Mapping[str, Any],
        selected_keys: frozenset[str] | None,
    ) -> AssembledOutput:
        return finalize_checkpoint_units(
            unit_results,
            scope=scope,
            target_settings=target_settings,
            mappings=mappings,
            selected_keys=selected_keys,
            options_type=CPFGMigrationOptions,
            planner_cls=CheckPointToFortiGatePlanner,
            renderer_cls=FGCLIRenderer,
            config=getattr(analysis, "config", analysis),
            derived=getattr(analysis, "derived", None),
        )


__all__ = ["CAPABILITIES", "CheckPointToFortiGateProvider"]
