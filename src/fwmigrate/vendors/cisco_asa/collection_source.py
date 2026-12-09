"""Cisco ASA collected source sanitization."""

from .transcript import clean_cisco_asa_transcript
from .sanitizer import sanitize_cisco_asa_source


class CiscoASACollectedSourceSanitizer:
    vendor_id = "cisco_asa"

    def sanitize(self, source_text: str) -> str:
        return sanitize_cisco_asa_source(clean_cisco_asa_transcript(source_text))
