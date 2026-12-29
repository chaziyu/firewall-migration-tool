"""Execute the extended FortiGate bindings in their historical order."""

from __future__ import annotations

from ...model.config import FortiGateConfig
from ..registry import EXTENDED_BINDINGS
from ..section_index import SectionIndex


def extract_selected_sections(index: SectionIndex, config: FortiGateConfig) -> None:
    for binding in EXTENDED_BINDINGS:
        binding.execute(index, config)
