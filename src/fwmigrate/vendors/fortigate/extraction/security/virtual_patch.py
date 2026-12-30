from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.virtual_patch import (
    FGVirtualPatchProfile,
)


def extract_virtual_patch_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'virtual-patch profile', 'virtual_patch_profiles', FGVirtualPatchProfile)
