from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.objects.vendor_metadata import (
    FGFirewallRegion,
    FGVendorMAC,
)


def _extract_selected_firewall_regions(tree, config):
    _simple_edits(tree, config, 'firewall region', 'firewall_regions', FGFirewallRegion, numeric_id=True)


def _extract_selected_vendor_macs(tree, config):
    _simple_edits(tree, config, 'firewall vendor-mac', 'vendor_macs', FGVendorMAC, numeric_id=True)
