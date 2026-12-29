from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
)
from fwmigrate.vendors.fortigate.model.system.fortiguard import FGFortiGuard


def _extract_selected_fortiguard(tree, config):
    _extract_config_settings(tree, config, 'system fortiguard', 'fortiguard', FGFortiGuard)
