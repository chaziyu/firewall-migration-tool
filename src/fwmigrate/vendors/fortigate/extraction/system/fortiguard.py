from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
)
from fwmigrate.vendors.fortigate.model.system.config import FGSystemConfig
from fwmigrate.vendors.fortigate.model.system.fortiguard import FGFortiGuard


def extract_fortiguard_settings(index: SectionIndex, config: FGSystemConfig) -> None:
    _extract_config_settings(index, config, 'system fortiguard', 'fortiguard', FGFortiGuard)
