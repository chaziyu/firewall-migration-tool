from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.security.email_filter import FGEmailFilterProfile


def _extract_selected_email_filter_profiles(tree, config):
    _simple_edits(tree, config, 'emailfilter profile', 'email_filter_profiles', FGEmailFilterProfile)
