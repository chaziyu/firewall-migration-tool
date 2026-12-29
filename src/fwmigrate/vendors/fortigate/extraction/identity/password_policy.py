from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
    extract_settings,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.identity.config import FGIdentityConfig
from fwmigrate.vendors.fortigate.model.identity.password_policy import (
    FGPasswordPolicy,
    FGSystemPasswordPolicy,
)


def extract_password_policies(index: SectionIndex, config: FGIdentityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'user password-policy', 'password_policies', FGPasswordPolicy)


def extract_system_password_policies(index: SectionIndex, config: FGIdentityConfig) -> None:
    extract_settings(index, config, 'system password-policy', 'system_password_policies', FGSystemPasswordPolicy)
