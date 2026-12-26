"""Registration of all six built-in offline conversion pairs."""

from __future__ import annotations

from importlib import import_module
from threading import Lock
from typing import Any

from .registry import PairRegistration, conversion_pairs, migration_planners


class _LazyMigrationPlanner:
    """Defer importing pair-specific planners until requested directly."""

    def __init__(self, source_vendor: str, target_vendor: str, module_name: str, class_name: str) -> None:
        self.source_vendor = source_vendor
        self.target_vendor = target_vendor
        self._module_name = module_name
        self._class_name = class_name
        self._planner = None
        self._lock = Lock()

    def _load(self):
        with self._lock:
            if self._planner is None:
                module = import_module(self._module_name)
                self._planner = getattr(module, self._class_name)()
            return self._planner

    def plan(self, source: Any, derived: Any, **options: Any) -> Any:
        return self._load().plan(source, derived, **options)


_BUILTIN_PAIRS: tuple[PairRegistration, ...] = (
    PairRegistration(
        pair_id="checkpoint_to_fortigate",
        source_vendor="checkpoint",
        target_vendor="fortigate",
        display_name="Check Point R81 to FortiGate",
        target_version="7.4.6",
        supported_formats=("conf", "cli"),
        output_filename="fortigate_config.conf",
        trailing_newline=True,
        partial_suffix=True,
        adapter_module="fwmigrate.conversion.checkpoint_to_fortigate.adapter",
        adapter_class="CheckPointToFortiGateAdapter",
        cli_module="fwmigrate.conversion.checkpoint_to_fortigate.application.cli",
    ),
    PairRegistration(
        pair_id="checkpoint_to_palo_alto",
        source_vendor="checkpoint",
        target_vendor="palo_alto",
        display_name="Check Point R81 to Palo Alto PAN-OS",
        target_version="11.1",
        supported_formats=("set",),
        output_filename="palo_alto_config.set",
        trailing_newline=True,
        partial_suffix=True,
        adapter_module="fwmigrate.conversion.checkpoint_to_palo_alto.adapter",
        adapter_class="CheckPointToPaloAltoAdapter",
        cli_module="fwmigrate.conversion.checkpoint_to_palo_alto.application.cli",
    ),
    PairRegistration(
        pair_id="cisco_asa_to_fortigate",
        source_vendor="cisco_asa",
        target_vendor="fortigate",
        display_name="Cisco ASA to FortiGate",
        target_version="7.4.6",
        supported_formats=("conf", "cli"),
        output_filename="fortigate_config.conf",
        trailing_newline=True,
        partial_suffix=True,
        adapter_module="fwmigrate.conversion.cisco_asa_to_fortigate.adapter",
        adapter_class="CiscoASAToFortiGateAdapter",
        cli_module="fwmigrate.conversion.cisco_asa_to_fortigate.application.cli",
    ),
    PairRegistration(
        pair_id="cisco_asa_to_palo_alto",
        source_vendor="cisco_asa",
        target_vendor="palo_alto",
        display_name="Cisco ASA to Palo Alto PAN-OS",
        target_version="11.1",
        supported_formats=("set",),
        output_filename="palo_alto_config.set",
        trailing_newline=True,
        partial_suffix=True,
        adapter_module="fwmigrate.conversion.cisco_asa_to_palo_alto.adapter",
        adapter_class="CiscoASAToPaloAltoAdapter",
        cli_module="fwmigrate.conversion.cisco_asa_to_palo_alto.application.cli",
    ),
    PairRegistration(
        pair_id="fortigate_to_palo_alto",
        source_vendor="fortigate",
        target_vendor="palo_alto",
        display_name="FortiGate to Palo Alto PAN-OS",
        target_version="11.1",
        supported_formats=("set",),
        output_filename="palo_alto_config.set",
        trailing_newline=False,
        partial_suffix=True,
        adapter_module="fwmigrate.conversion.fortigate_to_palo_alto.adapter",
        adapter_class="FortiGateToPaloAltoAdapter",
        cli_module="fwmigrate.conversion.fortigate_to_palo_alto.application.cli",
    ),
    PairRegistration(
        pair_id="palo_alto_to_fortigate",
        source_vendor="palo_alto",
        target_vendor="fortigate",
        display_name="Palo Alto PAN-OS to FortiGate",
        target_version="7.4.6",
        supported_formats=("cli", "conf"),
        output_filename="fortigate_config.conf",
        trailing_newline=False,
        partial_suffix=False,
        adapter_module="fwmigrate.conversion.palo_alto_to_fortigate.adapter",
        adapter_class="PaloAltoToFortiGateAdapter",
        cli_module="fwmigrate.conversion.palo_alto_to_fortigate.application.cli",
    ),
)

_BUILTIN_PLANNERS = (
    _LazyMigrationPlanner("checkpoint", "fortigate", "fwmigrate.conversion.checkpoint_to_fortigate", "CheckPointToFortiGatePlanner"),
    _LazyMigrationPlanner("checkpoint", "palo_alto", "fwmigrate.conversion.checkpoint_to_palo_alto", "CheckPointToPaloAltoPlanner"),
    _LazyMigrationPlanner("cisco_asa", "fortigate", "fwmigrate.conversion.cisco_asa_to_fortigate", "CiscoASAToFortiGatePlanner"),
    _LazyMigrationPlanner("cisco_asa", "palo_alto", "fwmigrate.conversion.cisco_asa_to_palo_alto", "CiscoASAToPaloAltoPlanner"),
    _LazyMigrationPlanner("fortigate", "palo_alto", "fwmigrate.conversion.fortigate_to_palo_alto", "FortiGateToPaloAltoPlanner"),
    _LazyMigrationPlanner("palo_alto", "fortigate", "fwmigrate.conversion.palo_alto_to_fortigate", "PaloAltoToFortiGatePlanner"),
)


def register_builtin_conversion_pairs() -> None:
    for pair in _BUILTIN_PAIRS:
        if not conversion_pairs.has_pair(pair.pair_id):
            conversion_pairs.register(pair)


def register_builtin_migration_planners() -> None:
    for planner in _BUILTIN_PLANNERS:
        if not migration_planners.has(planner.source_vendor, planner.target_vendor):
            migration_planners.register(planner, loader=planner._load)


def register_builtin_migration_workflows() -> None:
    # Unified into register_builtin_conversion_pairs().
    register_builtin_conversion_pairs()


__all__ = [
    "register_builtin_conversion_pairs",
    "register_builtin_migration_planners",
    "register_builtin_migration_workflows",
]
