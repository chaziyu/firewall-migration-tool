from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.system.config import FGSystemConfig
from fwmigrate.vendors.fortigate.model.system.storage import FGSystemStorage


def extract_system_storage_entries(index: SectionIndex, config: FGSystemConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'system storage', 'system_storage_entries', FGSystemStorage)
