from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.wireless.profiles import FGWirelessWIDSProfile


def _extract_selected_wids_profiles(tree, config):
    _simple_edits(tree, config, 'wireless-controller wids-profile', 'wids_profiles', FGWirelessWIDSProfile)
