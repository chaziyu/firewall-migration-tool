from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import evaluate_nodes
from fwmigrate.vendors.fortigate.extraction.primitives import (
    _has_config_evidence,
    assign_numeric_id,
    secret_present,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.routing.bgp import (
    FGBGPNeighbor,
    FGBGPNetwork,
    FGBGPRedistribute,
    FGBGPSettings,
)
from fwmigrate.vendors.fortigate.model.routing.config import FGRoutingConfig
from fwmigrate.vendors.fortigate.model.routing.ospf import (
    FGOSPFArea,
    FGOSPFInterface,
    FGOSPFNetwork,
    FGOSPFRedistribute,
    FGOSPFSettings,
)


def extract_bgp_settings(index: SectionIndex, config: FGRoutingConfig) -> None:
    path = "router bgp"
    for source in iter_section_configs(index, path):
        if not _has_config_evidence(source.config):
            continue
        evaluation = evaluate_nodes(path, (source.config,))
        values = source_model_kwargs(
            evaluation, model_type=FGBGPSettings, vdom=source.vdom,
            field_map={"as": "bgp_as"},
            source_scope=source.source_scope, source_parents=source.parent_objects)
        for child_name, field_name, sub_path in (
            ("neighbor", "neighbors", f"{path} neighbor"),
            ("neighbor-group", "neighbor_groups", f"{path} neighbor-group"),
        ):
            child = get_child_config(source.config, child_name)
            if child is not None:
                values[field_name] = []
                for edit in child.edits:
                    child_eval = evaluate_nodes(sub_path, (edit,))
                    child_values = source_model_kwargs(child_eval, model_type=FGBGPNeighbor)
                    child_values["ip"] = edit.name
                    child_values["password_configured"] = secret_present(edit, "password")
                    child_values["raw_extra"].pop("password", None)
                    values[field_name].append(FGBGPNeighbor(**child_values))
        for child_name, field_name, sub_path in (
            ("network", "networks", f"{path} network"),
            ("network6", "networks6", f"{path} network6"),
        ):
            child = get_child_config(source.config, child_name)
            if child is not None:
                values[field_name] = []
                for edit in child.edits:
                    child_eval = evaluate_nodes(sub_path, (edit,))
                    child_values = source_model_kwargs(child_eval, model_type=FGBGPNetwork)
                    assign_numeric_id(child_values, edit.name)
                    values[field_name].append(FGBGPNetwork(**child_values))
        for child_name, field_name, sub_path in (
            ("redistribute", "redistribute", f"{path} redistribute"),
            ("redistribute6", "redistribute6", f"{path} redistribute6"),
        ):
            child = get_child_config(source.config, child_name)
            if child is not None:
                values[field_name] = []
                for edit in child.edits:
                    child_eval = evaluate_nodes(sub_path, (edit,))
                    child_values = source_model_kwargs(child_eval, model_type=FGBGPRedistribute, name=edit.name)
                    values[field_name].append(FGBGPRedistribute(**child_values))
        config.bgp_settings.append(FGBGPSettings(**values))


def extract_ospf_settings(index: SectionIndex, config: FGRoutingConfig) -> None:
    path = "router ospf"
    for source in iter_section_configs(index, path):
        if not _has_config_evidence(source.config):
            continue
        evaluation = evaluate_nodes(path, (source.config,))
        values = source_model_kwargs(evaluation, model_type=FGOSPFSettings, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        area_cfg = get_child_config(source.config, "area")
        if area_cfg is not None:
            values["areas"] = []
            for edit in area_cfg.edits:
                child_eval = evaluate_nodes(f"{path} area", (edit,))
                child_values = source_model_kwargs(child_eval, model_type=FGOSPFArea)
                child_values["id"] = edit.name
                values["areas"].append(FGOSPFArea(**child_values))
        intf_cfg = get_child_config(source.config, "ospf-interface")
        if intf_cfg is not None:
            values["ospf_interfaces"] = []
            for edit in intf_cfg.edits:
                child_eval = evaluate_nodes(f"{path} ospf-interface", (edit,))
                child_values = source_model_kwargs(child_eval, model_type=FGOSPFInterface, name=edit.name)
                child_values["auth_key_configured"] = secret_present(edit, "authentication-key")
                child_values["raw_extra"].pop("authentication-key", None)
                values["ospf_interfaces"].append(FGOSPFInterface(**child_values))
        net_cfg = get_child_config(source.config, "network")
        if net_cfg is not None:
            values["networks"] = []
            for edit in net_cfg.edits:
                child_eval = evaluate_nodes(f"{path} network", (edit,))
                child_values = source_model_kwargs(child_eval, model_type=FGOSPFNetwork)
                assign_numeric_id(child_values, edit.name)
                values["networks"].append(FGOSPFNetwork(**child_values))
        redist_cfg = get_child_config(source.config, "redistribute")
        if redist_cfg is not None:
            values["redistribute"] = []
            for edit in redist_cfg.edits:
                child_eval = evaluate_nodes(f"{path} redistribute", (edit,))
                child_values = source_model_kwargs(child_eval, model_type=FGOSPFRedistribute, name=edit.name)
                values["redistribute"].append(FGOSPFRedistribute(**child_values))
        config.ospf_settings.append(FGOSPFSettings(**values))
