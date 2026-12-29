from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.email_filter import FGEmailFilterProfile


def extract_email_filter_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    _simple_edits(index, config, 'emailfilter profile', 'email_filter_profiles', FGEmailFilterProfile)
