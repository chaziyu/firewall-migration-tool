"""Executable capability provider for Check Point -> PAN-OS 11.1."""

from __future__ import annotations

from typing import Any, Mapping

from ..checkpoint_provider import finalize_checkpoint_units, make_checkpoint_handler
from ..contracts import AssembledOutput, ConversionCapability, UnitResult
from .options import CPPANMigrationOptions
from .planner import CheckPointToPaloAltoPlanner
from .rendering.panos import PANSetRenderer

FULL = frozenset({"full"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})

CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability("addresses", "network_objects", "Check Point hosts, networks, ranges and groups", handler=make_checkpoint_handler("addresses", options_type=CPPANMigrationOptions, planner_cls=CheckPointToPaloAltoPlanner), cache_boundary="atomic_group", scopes=FULL_ADDR, global_mapping_keys=("domain", "policy_package", "target_vsys", "virtual_router"), display_name="Network Objects"),
    ConversionCapability("services", "service_objects", "Check Point TCP/UDP/ICMP services and groups", handler=make_checkpoint_handler("services", options_type=CPPANMigrationOptions, planner_cls=CheckPointToPaloAltoPlanner), cache_boundary="atomic_group", scopes=FULL_SVC, global_mapping_keys=("domain", "policy_package", "target_vsys", "virtual_router"), display_name="Service Objects"),
    ConversionCapability("policies", "access_layers", "Ordered Check Point access layer rules and NAT", handler=make_checkpoint_handler("policies", options_type=CPPANMigrationOptions, planner_cls=CheckPointToPaloAltoPlanner), required_mappings=("policy_package", "access_layer", "target_vsys"), dependencies=("addresses", "services"), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("domain", "policy_package", "access_layer", "target_vsys", "virtual_router"), display_name="Access Policies & NAT"),
)


class CheckPointToPaloAltoProvider:
    pair_id = "checkpoint_to_palo_alto"
    source_vendor = "checkpoint"
    target_vendor = "palo_alto"
    target_version = "11.1"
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
            options_type=CPPANMigrationOptions,
            planner_cls=CheckPointToPaloAltoPlanner,
            renderer_cls=PANSetRenderer,
            config=getattr(analysis, "config", analysis),
            derived=getattr(analysis, "derived", None),
        )


__all__ = ["CAPABILITIES", "CheckPointToPaloAltoProvider"]
