"""Sanitize portable PAN-OS XML evidence using the existing secret-key policy."""
import xml.etree.ElementTree as ET
from .sanitization import sanitize_panos_element
from .xml_loader import reject_unsafe_xml_declarations


class PANOSCollectedSourceSanitizer:
    vendor_id = 'palo_alto'

    def sanitize(self, source_text):
        reject_unsafe_xml_declarations(source_text)
        try:
            root = ET.fromstring(source_text)
        except ET.ParseError as exc:
            raise ValueError('Invalid PAN-OS XML source') from exc
        changed = sanitize_panos_element(root)
        # Redact XML values before serialization so CLI patterns cannot corrupt markup.
        return ET.tostring(root, encoding='unicode') if changed else source_text
