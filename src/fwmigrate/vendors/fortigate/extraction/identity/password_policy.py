from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.identity.password_policy import (
    FGPasswordPolicy,
    FGSystemPasswordPolicy,
)


def _extract_selected_password_policies(tree, config):
    _simple_edits(tree, config, 'user password-policy', 'password_policies', FGPasswordPolicy)


def _extract_selected_system_password_policies(tree, config):
    _extract_config_settings(tree, config, 'system password-policy', 'system_password_policies', FGSystemPasswordPolicy)
