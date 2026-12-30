from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.firewall.policy_helpers import (
    _extract_numbered_policies,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.firewall.config import FGFirewallConfig
from fwmigrate.vendors.fortigate.model.firewall.proxy import FGProxyPolicy


def extract_proxy_policies(index: SectionIndex, config: FGFirewallConfig) -> None:
    _extract_numbered_policies(index, config, 'firewall proxy-policy', 'proxy_policies', FGProxyPolicy)
