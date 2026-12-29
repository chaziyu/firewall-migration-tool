from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.wireless.config import FGWirelessConfig
from fwmigrate.vendors.fortigate.model.wireless.profiles import FGWirelessWIDSProfile


def extract_wids_profiles(index: SectionIndex, config: FGWirelessConfig) -> None:
    _simple_edits(index, config, 'wireless-controller wids-profile', 'wids_profiles', FGWirelessWIDSProfile)
