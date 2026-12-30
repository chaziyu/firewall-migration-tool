from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_settings,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.routing.config import FGRoutingConfig
from fwmigrate.vendors.fortigate.model.routing.settings import FGRouterSettings


def extract_router_settings(index: SectionIndex, config: FGRoutingConfig) -> None:
    extract_settings(index, config, 'router setting', 'router_settings', FGRouterSettings, skip_empty=True)
