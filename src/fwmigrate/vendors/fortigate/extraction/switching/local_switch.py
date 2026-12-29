from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.switching.local_switch import FGPhysicalSwitch


def _extract_selected_physical_switches(tree, config):
    _simple_edits(tree, config, 'system physical-switch', 'physical_switches', FGPhysicalSwitch)
