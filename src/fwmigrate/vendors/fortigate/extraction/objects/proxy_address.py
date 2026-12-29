from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.config import FGObjectConfig
from fwmigrate.vendors.fortigate.model.objects.proxy_address import FGProxyAddress


def extract_proxy_addresses(index: SectionIndex, config: FGObjectConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'firewall proxy-address', 'proxy_addresses', FGProxyAddress)
