from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    assign_numeric_id,
    extract_settings,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.system.config import FGSystemConfig
from fwmigrate.vendors.fortigate.model.system.settings import (
    FGGlobalSettings,
    FGSessionTTLPort,
    FGSystemSettings,
)


def extract_session_ttl_ports(index: SectionIndex, config: FGSystemConfig) -> None:
    for source in iter_section_configs(index, "system session-ttl"):
        for child in source.config.children:
            if child.name != "port":
                continue
            for edit in child.edits:
                evaluation = evaluate_edit("system session-ttl port", edit)
                values = source_model_kwargs(evaluation, model_type=FGSessionTTLPort, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
                assign_numeric_id(values, edit.name)
                config.session_ttl_ports.append(FGSessionTTLPort(**values))


def extract_global_settings(index: SectionIndex, config: FGSystemConfig) -> None:
    extract_settings(index, config, 'system global', 'global_settings', FGGlobalSettings, destination_policy='tuple')


def extract_system_settings(index: SectionIndex, config: FGSystemConfig) -> None:
    extract_settings(index, config, 'system settings', 'system_settings', FGSystemSettings)
