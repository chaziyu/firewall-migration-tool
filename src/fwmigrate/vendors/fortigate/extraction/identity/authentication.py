from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.firewall.policy_helpers import (
    _extract_numbered_policies,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.identity.authentication import (
    FGAuthPolicy,
)
from fwmigrate.vendors.fortigate.model.identity.config import FGIdentityConfig






def extract_auth_policies(index: SectionIndex, config: FGIdentityConfig) -> None:
    _extract_numbered_policies(index, config, 'firewall auth-policy', 'auth_policies', FGAuthPolicy)
