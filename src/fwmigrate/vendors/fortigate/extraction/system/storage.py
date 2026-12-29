from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.system.storage import FGSystemStorage


def _extract_selected_system_storage_entries(tree, config):
    _simple_edits(tree, config, 'system storage', 'system_storage_entries', FGSystemStorage)
