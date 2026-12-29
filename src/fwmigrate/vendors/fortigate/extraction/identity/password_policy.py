from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.identity.config import FGIdentityConfig
from fwmigrate.vendors.fortigate.model.identity.password_policy import (
    FGPasswordPolicy,
    FGSystemPasswordPolicy,
)


def extract_password_policies(index: SectionIndex, config: FGIdentityConfig) -> None:
    _simple_edits(index, config, 'user password-policy', 'password_policies', FGPasswordPolicy)


def extract_system_password_policies(index: SectionIndex, config: FGIdentityConfig) -> None:
    _extract_config_settings(index, config, 'system password-policy', 'system_password_policies', FGSystemPasswordPolicy)
