from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.security.virtual_patch import (
    FGVirtualPatchProfile,
)


def _extract_selected_virtual_patch_profiles(tree, config):
    _simple_edits(tree, config, 'virtual-patch profile', 'virtual_patch_profiles', FGVirtualPatchProfile)
