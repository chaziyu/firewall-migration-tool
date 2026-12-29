from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.firewall.policy_helpers import (
    _extract_numbered_policies,
)
from fwmigrate.vendors.fortigate.model.firewall.proxy import FGProxyPolicy


def _extract_selected_proxy_policies(tree, config):
    _extract_numbered_policies(tree, config, 'firewall proxy-policy', 'proxy_policies', FGProxyPolicy)
