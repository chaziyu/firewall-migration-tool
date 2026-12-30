from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.wireless.config import FGWirelessConfig
from fwmigrate.vendors.fortigate.model.wireless.profiles import FGWirelessWIDSProfile


def extract_wids_profiles(index: SectionIndex, config: FGWirelessConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'wireless-controller wids-profile', 'wids_profiles', FGWirelessWIDSProfile)
