"""Cisco ASA collected source sanitization."""

from fwmigrate.extraction.sanitize import sanitize_raw_text
from .transcript import clean_cisco_asa_transcript


class CiscoASACollectedSourceSanitizer:
    vendor_id = "cisco_asa"

    def sanitize(self, source_text: str) -> str:
        return sanitize_raw_text(clean_cisco_asa_transcript(source_text))
