from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
)
from fwmigrate.vendors.fortigate.model.routing.ospf import FGOSPFv3Settings


def _extract_selected_ospf_ipv6_settings(tree, config):
    _extract_config_settings(tree, config, 'router ospf6', 'ospf_ipv6_settings', FGOSPFv3Settings, skip_empty=True)
