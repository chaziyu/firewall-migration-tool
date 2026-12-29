from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.firewall.policy_helpers import (
    _extract_numbered_policies,
)
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.identity.authentication import (
    FGAuthenticationRule,
    FGAuthenticationScheme,
    FGAuthPolicy,
)


def _extract_selected_authentication_rules(tree, config):
    _simple_edits(tree, config, 'authentication rule', 'authentication_rules', FGAuthenticationRule)


def _extract_selected_authentication_schemes(tree, config):
    _simple_edits(tree, config, 'authentication scheme', 'authentication_schemes', FGAuthenticationScheme)


def _extract_selected_auth_policies(tree, config):
    _extract_numbered_policies(tree, config, 'firewall auth-policy', 'auth_policies', FGAuthPolicy)
