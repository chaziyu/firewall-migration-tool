from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.switching.config import FGSwitchingConfig
from fwmigrate.vendors.fortigate.model.switching.local_switch import FGPhysicalSwitch


def extract_physical_switches(index: SectionIndex, config: FGSwitchingConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'system physical-switch', 'physical_switches', FGPhysicalSwitch)
