from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
)
from fwmigrate.vendors.fortigate.model.logging.fortiguard import FGLogFortiGuardSettings


def _extract_selected_log_fortiguard_settings(tree, config):
    _extract_config_settings(tree, config, 'log fortiguard setting', 'log_fortiguard_settings', FGLogFortiGuardSettings)
