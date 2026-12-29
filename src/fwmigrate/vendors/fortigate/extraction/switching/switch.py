from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.common.scope import source_scope
from fwmigrate.vendors.fortigate.model.switching.config import FGSwitchingConfig
from fwmigrate.vendors.fortigate.model.switching.local_switch import (
    FGSoftwareSwitch,
    FGVirtualSwitch,
    FGVirtualSwitchPort,
)
from fwmigrate.vendors.fortigate.model.switching.managed_switch import (
    FGManagedSwitch,
    FGManagedSwitchPort,
)
from fwmigrate.vendors.fortigate.nodes import EditNode


def extract_software_switches(index: SectionIndex, config: FGSwitchingConfig) -> None:
    """Extract explicit software-switch members with their source VDOM."""
    grouped: dict[tuple[str | None, str, str], list[EditNode]] = {}
    for source in iter_section_edits(index, "system switch-interface"):
        grouped.setdefault((source.vdom, source.cli_scope, source.edit.name), []).append(source.edit)
    for (vdom, _cli_scope, name), edits in grouped.items():
        evaluation = evaluate_edit_sequence("system switch-interface", edits)
        values = source_model_kwargs(
            evaluation,
            model_type=FGSoftwareSwitch,
            name=name,
            vdom=vdom,
            source_scope=source_scope(_cli_scope, vdom), source_key=name,
            field_map={"member": "members", "intra-switch-policy": "intra_switch_policy"},
        )
        config.software_switches.append(FGSoftwareSwitch(**values))


def extract_virtual_switches(index: SectionIndex, config: FGSwitchingConfig) -> None:
    path = "system virtual-switch"
    for source in iter_section_edits(index, path):
        values = source_model_kwargs(
            evaluate_edit(path, source.edit), model_type=FGVirtualSwitch,
            name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        ports = get_child_config(source.edit, "port")
        if ports is not None:
            values["ports"] = []
            for edit in ports.edits:
                port_values = source_model_kwargs(
                    evaluate_edit(f"{path} port", edit), model_type=FGVirtualSwitchPort,
                    name=edit.name,
                )
                values["ports"].append(FGVirtualSwitchPort(**port_values))
        config.virtual_switches.append(FGVirtualSwitch(**values))


def extract_managed_switches(index: SectionIndex, config: FGSwitchingConfig) -> None:
    path = "switch-controller managed-switch"
    for source in iter_section_edits(index, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGManagedSwitch, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["switch_id"] = source.edit.name
        ports_cfg = get_child_config(source.edit, "ports")
        if ports_cfg is not None:
            values["ports"] = []
            for edit in ports_cfg.edits:
                child_eval = evaluate_edit(f"{path} ports", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGManagedSwitchPort)
                child_values["port_name"] = edit.name
                child_values["switch_id"] = source.edit.name
                values["ports"].append(FGManagedSwitchPort(**child_values))
        config.managed_switches.append(FGManagedSwitch(**values))
