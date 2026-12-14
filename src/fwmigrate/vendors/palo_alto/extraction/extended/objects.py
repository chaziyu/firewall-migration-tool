"""PAN-OS extended section extractors (objects)."""

from __future__ import annotations

import xml.etree.ElementTree as ET


from ...model.extended_sections import (
    PANCustomApplication, PANExternalList,
)
from ...sanitization import sanitize_panos_attributes
from ...schema_registry import PANPathSpec
from ...source_context import PANWalkContext
from ..common import structured_xml_capture


from .shared import (
    _named,
    _text,
)


def extract_custom_application(element, path, context, source_order, spec):
    item = _named(PANCustomApplication, element, path, context, source_order, spec)
    default = element.find("default")
    if default is not None:
        captured = structured_xml_capture(default)
        item.default = sanitize_panos_attributes(captured) if isinstance(captured, dict) else {"value": sanitize_panos_attributes(captured)}
        item.explicit_fields.add("default")
    signature = element.find("signature")
    if signature is not None:
        item.signature = sanitize_panos_attributes(structured_xml_capture(signature))
        item.explicit_fields.add("signature")
    return item

def extract_external_list(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec):
    item = _named(PANExternalList, element, path, context, source_order, spec, secret_fields=("password_configured",), secret_paths={"password_configured": ("type/*/password", "password")})
    type_node = element.find("type")
    if type_node is not None:
        item.type = sanitize_panos_attributes(structured_xml_capture(type_node))
        item.explicit_fields.add("type")
        branch = next(iter(type_node), None)
        if branch is not None:
            if branch.find("url") is not None:
                item.url = _text(branch.find("url"))
                item.explicit_fields.add("url")
            if branch.find("certificate-profile") is not None:
                item.certificate_profile = _text(branch.find("certificate-profile"))
                item.explicit_fields.add("certificate_profile")
            if branch.find("recurring") is not None:
                item.recurring = sanitize_panos_attributes(structured_xml_capture(branch.find("recurring")))
                item.explicit_fields.add("recurring")
            if branch.find("auth/username") is not None:
                item.username = _text(branch.find("auth/username"))
                item.explicit_fields.add("username")
            if branch.find("auth/password") is not None:
                item.password_configured = True
                item.explicit_fields.add("password_configured")
    return item
