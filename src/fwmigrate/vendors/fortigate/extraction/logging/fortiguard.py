from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_settings,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.logging.config import FGLoggingConfig
from fwmigrate.vendors.fortigate.model.logging.fortiguard import FGLogFortiGuardSettings


def extract_log_fortiguard_settings(index: SectionIndex, config: FGLoggingConfig) -> None:
    extract_settings(index, config, 'log fortiguard setting', 'log_fortiguard_settings', FGLogFortiGuardSettings)
