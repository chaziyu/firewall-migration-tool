"""Registration of built-in pair-specific migration planners."""

from importlib import import_module
from threading import Lock
from typing import Any

from .registry import migration_planners
from .workflow_registry import MigrationWorkflowRegistration, migration_workflows


class _LazyMigrationPlanner:
    """Defer importing pair-specific planners until the pair is actually requested."""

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


def _lazy_cli_application(module_name: str):
    def _run_cli(*args, **kwargs):
        module = import_module(module_name)
        return module.run_cli(*args, **kwargs)

    return _run_cli


_BUILTIN_PLANNERS = (
    _LazyMigrationPlanner("checkpoint", "fortigate", "fwmigrate.conversion.checkpoint_to_fortigate", "CheckPointToFortiGatePlanner"),
    _LazyMigrationPlanner("checkpoint", "palo_alto", "fwmigrate.conversion.checkpoint_to_palo_alto", "CheckPointToPaloAltoPlanner"),
    _LazyMigrationPlanner("cisco_asa", "fortigate", "fwmigrate.conversion.cisco_asa_to_fortigate", "CiscoASAToFortiGatePlanner"),
    _LazyMigrationPlanner("cisco_asa", "palo_alto", "fwmigrate.conversion.cisco_asa_to_palo_alto", "CiscoASAToPaloAltoPlanner"),
    _LazyMigrationPlanner("fortigate", "palo_alto", "fwmigrate.conversion.fortigate_to_palo_alto", "FortiGateToPaloAltoPlanner"),
    _LazyMigrationPlanner("palo_alto", "fortigate", "fwmigrate.conversion.palo_alto_to_fortigate", "PaloAltoToFortiGatePlanner"),
)
_BUILTIN_WORKFLOWS = (
    MigrationWorkflowRegistration(
        pair_id="checkpoint_to_fortigate",
        source_vendor="checkpoint",
        target_vendor="fortigate",
        display_name="Check Point R81 to FortiGate",
        api_prefix="/api/migration/checkpoint_to_fortigate",
        supported_formats=("conf", "cli"),
        supported_target_versions=("7.4.6",),
        export_available=True,
        destination_aware_available=True,
        deployment_available=False,
        mapping_workflow="Select one Check Point domain, policy package, access layer, and explicit target VDOM in Central NAT mode.",
        destination_comparison="Optional FortiOS 7.4.6 snapshot verifies Central NAT, exact object reuse/conflicts, and empty traffic tables.",
        execution_mode="Offline FortiOS 7.4.6 CLI export; live device execution unavailable.",
        activation_steps=("Review migration decisions and dispositions", "Supply optional FortiGate snapshot and resolve blockers", "Validate and apply fortigate_config.conf manually on target FortiGate"),
        coverage_documentation="docs/architecture/migration.md",
        cli_application=_lazy_cli_application("fwmigrate.conversion.checkpoint_to_fortigate.application.cli"),
    ),
    MigrationWorkflowRegistration(
        pair_id="checkpoint_to_palo_alto",
        source_vendor="checkpoint",
        target_vendor="palo_alto",
        display_name="Check Point R81 to Palo Alto PAN-OS",
        api_prefix="/api/migration/checkpoint_to_palo_alto",
        supported_formats=("set",),
        supported_target_versions=("11.1",),
        export_available=True,
        destination_aware_available=True,
        deployment_available=False,
        mapping_workflow="Select one Check Point domain, policy package, access layer, standalone PAN-OS 11.1 VSYS, and Virtual Router.",
        destination_comparison="Optional PAN-OS 11.1 XML snapshot verifies standalone mode, VSYS, object reuse/conflicts, and empty rulebases.",
        execution_mode="Offline PAN-OS 11.1 `.set` export; live device execution unavailable.",
        activation_steps=("Review migration decisions and dispositions", "Supply optional PAN-OS XML snapshot and resolve blockers", "Load `.set` commands and run commit check manually"),
        coverage_documentation="docs/architecture/migration.md",
        cli_application=_lazy_cli_application("fwmigrate.conversion.checkpoint_to_palo_alto.application.cli"),
    ),
    MigrationWorkflowRegistration(
        pair_id="cisco_asa_to_fortigate",
        source_vendor="cisco_asa",
        target_vendor="fortigate",
        display_name="Cisco ASA to FortiGate",
        api_prefix="/api/migration/cisco_asa_to_fortigate",
        supported_formats=("conf", "cli"),
        supported_target_versions=("7.4.6",),
        export_available=True,
        destination_aware_available=True,
        deployment_available=False,
        mapping_workflow="Select one routed ASA context, explicit target VDOM, Central NAT mode, and interface/egress mappings.",
        destination_comparison="Optional FortiOS 7.4.6 snapshot verifies Central NAT, object reuse/conflicts, interface availability, and empty rule tables.",
        execution_mode="Offline FortiOS 7.4.6 candidate/deployable CLI export; live device execution unavailable.",
        activation_steps=("Review migration decisions and egress proofs", "Supply target snapshot and resolve blockers", "Validate deployable_config.conf manually on target FortiGate"),
        coverage_documentation="docs/architecture/migration.md",
        cli_application=_lazy_cli_application("fwmigrate.conversion.cisco_asa_to_fortigate.application.cli"),
    ),
    MigrationWorkflowRegistration(
        pair_id="cisco_asa_to_palo_alto",
        source_vendor="cisco_asa",
        target_vendor="palo_alto",
        display_name="Cisco ASA to Palo Alto PAN-OS",
        api_prefix="/api/migration/cisco_asa_to_palo_alto",
        supported_formats=("set",),
        supported_target_versions=("11.1",),
        export_available=True,
        destination_aware_available=True,
        deployment_available=False,
        mapping_workflow="Select one routed ASA context, standalone PAN-OS 11.1 VSYS, Virtual Router, and interface/zone mappings.",
        destination_comparison="Optional PAN-OS 11.1 XML snapshot verifies standalone mode, VSYS, object reuse/conflicts, and empty rulebases.",
        execution_mode="Offline PAN-OS 11.1 `.set` candidate/deployable export; live device execution unavailable.",
        activation_steps=("Review migration decisions and Pre-NAT/Post-NAT reconciliation", "Supply target XML snapshot and resolve blockers", "Load `.set` commands and run commit check manually"),
        coverage_documentation="docs/architecture/migration.md",
        cli_application=_lazy_cli_application("fwmigrate.conversion.cisco_asa_to_palo_alto.application.cli"),
    ),
    MigrationWorkflowRegistration(
        pair_id="fortigate_to_palo_alto",
        mapping_workflow="Assisted mapping with evidence-based suggestions and engineer confirmation.",
        destination_comparison="Native XML comparison, reuse and approved additive configuration; unsupported dependencies remain blocked.",
        execution_mode="Offline PAN-OS 11.1 .set candidate export; live device execution unavailable.",
        activation_steps=("Review target evidence and mappings", "Approve the current design", "Push and validate the candidate", "Explicitly commit"),
        supported_target_versions=("11.1",),
        coverage_documentation="docs/architecture/migration.md",
        source_vendor="fortigate",
        target_vendor="palo_alto",
        display_name="FortiGate to Palo Alto PAN-OS",
        api_prefix="/api/migration",
        supported_formats=("set",),
        export_available=True,
        destination_aware_available=True,
        deployment_available=False,
    ),
    MigrationWorkflowRegistration(
        pair_id="palo_alto_to_fortigate",
        mapping_workflow="Automatic target proposals with reviewed placement, verified source behavior and grouped remaining choices.",
        destination_comparison="Exact reuse and explicitly empty target tables; populated traffic placement stays blocked.",
        execution_mode="Offline CLI export; live execution unavailable.",
        activation_steps=("Review and approve the export", "Apply and validate on the device manually", "Activate and save manually"),
        supported_target_versions=("7.4.6",),
        coverage_documentation="docs/architecture/migration.md",
        source_vendor="palo_alto",
        target_vendor="fortigate",
        display_name="Palo Alto PAN-OS to FortiGate",
        api_prefix="/api/migration/palo_alto_to_fortigate",
        supported_formats=("cli",),
        export_available=True,
        destination_aware_available=True,
        deployment_available=False,
    ),
)


def register_builtin_migration_planners() -> None:
    for planner in _BUILTIN_PLANNERS:
        if not migration_planners.has(planner.source_vendor, planner.target_vendor):
            migration_planners.register(planner, loader=planner._load)


def register_builtin_migration_workflows() -> None:
    for workflow in _BUILTIN_WORKFLOWS:
        if not migration_planners.has(workflow.source_vendor, workflow.target_vendor):
            raise KeyError(
                f"Planner '{workflow.source_vendor}_to_{workflow.target_vendor}' is not implemented"
            )
        if not workflow.api_prefix or not workflow.supported_formats:
            raise ValueError(f"Export workflow '{workflow.pair_id}' requires an application path and format")
        try:
            migration_workflows.get(workflow.source_vendor, workflow.target_vendor)
        except KeyError:
            migration_workflows.register(workflow)


__all__ = ["register_builtin_migration_planners", "register_builtin_migration_workflows"]
