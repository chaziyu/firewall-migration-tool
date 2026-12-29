from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
)
from fwmigrate.vendors.fortigate.model.routing.settings import FGRouterSettings


def _extract_selected_router_settings(tree, config):
    _extract_config_settings(tree, config, 'router setting', 'router_settings', FGRouterSettings, skip_empty=True)
