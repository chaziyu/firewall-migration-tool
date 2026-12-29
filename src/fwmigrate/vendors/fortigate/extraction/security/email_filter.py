from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.email_filter import FGEmailFilterProfile


def extract_email_filter_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'emailfilter profile', 'email_filter_profiles', FGEmailFilterProfile)
