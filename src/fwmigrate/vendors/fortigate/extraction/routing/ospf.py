from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_settings,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.routing.config import FGRoutingConfig
from fwmigrate.vendors.fortigate.model.routing.ospf import FGOSPFv3Settings


def extract_ospf_ipv6_settings(index: SectionIndex, config: FGRoutingConfig) -> None:
    extract_settings(index, config, 'router ospf6', 'ospf_ipv6_settings', FGOSPFv3Settings, skip_empty=True)
