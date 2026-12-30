from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.objects.config import FGObjectConfig
from fwmigrate.vendors.fortigate.model.objects.service import (
    FGService,
    FGServiceCategory,
    FGServiceGroup,
)


def extract_services(index: SectionIndex, config: FGObjectConfig) -> None:
    """Extract service categories, custom services and groups in source order."""
    extract_named_or_numbered_edits(
        index, config, "firewall service category", "service_categories", FGServiceCategory
    )
    extract_named_or_numbered_edits(
        index, config, "firewall service custom", "services", FGService
    )
    extract_named_or_numbered_edits(
        index, config, "firewall service group", "service_groups", FGServiceGroup,
        field_map={"member": "members"},
    )
