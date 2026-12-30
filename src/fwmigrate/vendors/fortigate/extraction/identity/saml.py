from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.identity.config import FGIdentityConfig
from fwmigrate.vendors.fortigate.model.identity.saml import FGSAMLServer


def extract_saml_servers(index: SectionIndex, config: FGIdentityConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'user saml', 'saml_servers', FGSAMLServer)
