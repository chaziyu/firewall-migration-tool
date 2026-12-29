from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.firewall.policy_helpers import (
    _extract_numbered_policies,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.identity.authentication import (
    FGAuthenticationRule,
    FGAuthenticationScheme,
    FGAuthPolicy,
)
from fwmigrate.vendors.fortigate.model.identity.config import FGIdentityConfig


def extract_authentication_rules(index: SectionIndex, config: FGIdentityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'authentication rule', 'authentication_rules', FGAuthenticationRule)


def extract_authentication_schemes(index: SectionIndex, config: FGIdentityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'authentication scheme', 'authentication_schemes', FGAuthenticationScheme)


def extract_auth_policies(index: SectionIndex, config: FGIdentityConfig) -> None:
    _extract_numbered_policies(index, config, 'firewall auth-policy', 'auth_policies', FGAuthPolicy)
