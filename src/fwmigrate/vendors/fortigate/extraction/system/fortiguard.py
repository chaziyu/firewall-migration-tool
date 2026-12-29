from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_settings,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.system.config import FGSystemConfig
from fwmigrate.vendors.fortigate.model.system.fortiguard import FGFortiGuard


def extract_fortiguard_settings(index: SectionIndex, config: FGSystemConfig) -> None:
    extract_settings(index, config, 'system fortiguard', 'fortiguard', FGFortiGuard)
