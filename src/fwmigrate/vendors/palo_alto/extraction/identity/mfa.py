"""PAN-OS MFA server profile extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.identity.authentication import PANMFAServerProfile

from ...sanitization import sanitize_panos_attributes
from ..common import build_named_model, non_empty_text, structured_xml_capture
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_mfa_server(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANMFAServerProfile:
    item = build_named_model(
        PANMFAServerProfile,
        element,
        path,
        context,
        source_order,
        spec,
        secret_fields=("secret_configured",),
        secret_paths={"secret_configured": ("mfa-vendor-type/*/secret", "mfa-config/*/secret", "secret")},
    )
    mvt = element.find("mfa-vendor-type")
    if mvt is not None:
        branch = next(iter(mvt), None)
        item.mfa_vendor_type = branch.tag if branch is not None else non_empty_text(mvt)
        item.explicit_fields.add("mfa_vendor_type")
    cfg = element.find("mfa-config")
    if cfg is not None:
        item.mfa_config = sanitize_panos_attributes(structured_xml_capture(cfg))
        item.explicit_fields.add("mfa_config")
    return item
