from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
)
from fwmigrate.vendors.fortigate.model.routing.rip import FGRIPSettings


def _extract_selected_rip_settings(tree, config):
    _extract_config_settings(tree, config, 'router rip', 'rip_settings', FGRIPSettings, skip_empty=True)
