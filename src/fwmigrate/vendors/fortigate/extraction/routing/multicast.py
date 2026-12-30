from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_config,
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    _has_config_evidence,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.routing.config import FGRoutingConfig
from fwmigrate.vendors.fortigate.model.routing.multicast import (
    FGMulticastInterface,
    FGRouterMulticast,
)


def extract_router_multicast_settings(index: SectionIndex, config: FGRoutingConfig) -> None:
    path = "router multicast"
    for source in iter_section_configs(index, path):
        if not _has_config_evidence(source.config):
            continue
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(evaluation, model_type=FGRouterMulticast, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
        intf_cfg = get_child_config(source.config, "interface")
        if intf_cfg is not None:
            values["interfaces"] = []
            for edit in intf_cfg.edits:
                child_eval = evaluate_edit(f"{path} interface", edit)
                child_values = source_model_kwargs(child_eval, model_type=FGMulticastInterface, name=edit.name)
                values["interfaces"].append(FGMulticastInterface(**child_values))
        config.router_multicast.append(FGRouterMulticast(**values))
