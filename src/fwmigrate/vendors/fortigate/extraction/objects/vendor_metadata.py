from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.config import FGObjectConfig
from fwmigrate.vendors.fortigate.model.objects.vendor_metadata import (
    FGFirewallRegion,
    FGVendorMAC,
)


def extract_firewall_regions(index: SectionIndex, config: FGObjectConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'firewall region', 'firewall_regions', FGFirewallRegion, numeric_id=True)


def extract_vendor_macs(index: SectionIndex, config: FGObjectConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'firewall vendor-mac', 'vendor_macs', FGVendorMAC, numeric_id=True)
