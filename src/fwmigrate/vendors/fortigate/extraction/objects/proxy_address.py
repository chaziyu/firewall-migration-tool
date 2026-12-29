from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.objects.proxy_address import FGProxyAddress


def _extract_selected_proxy_addresses(tree, config):
    _simple_edits(tree, config, 'firewall proxy-address', 'proxy_addresses', FGProxyAddress)
