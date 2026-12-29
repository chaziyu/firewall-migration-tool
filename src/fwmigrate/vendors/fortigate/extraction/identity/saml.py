from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.identity.saml import FGSAMLServer


def _extract_selected_saml_servers(tree, config):
    _simple_edits(tree, config, 'user saml', 'saml_servers', FGSAMLServer)
