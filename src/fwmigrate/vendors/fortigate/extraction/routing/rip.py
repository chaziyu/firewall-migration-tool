from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
)
from fwmigrate.vendors.fortigate.model.routing.config import FGRoutingConfig
from fwmigrate.vendors.fortigate.model.routing.rip import FGRIPSettings


def extract_rip_settings(index: SectionIndex, config: FGRoutingConfig) -> None:
    _extract_config_settings(index, config, 'router rip', 'rip_settings', FGRIPSettings, skip_empty=True)
