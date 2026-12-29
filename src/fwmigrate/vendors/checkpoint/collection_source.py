"""Check Point collected bundle validation and sanitization."""

import json

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from .gaia import is_gaia_confd_initial, sanitize_gaia_confd_text


class CheckPointCollectedSourceSanitizer:
    vendor_id = "checkpoint"

    def sanitize_data(self, data: dict) -> dict:
        if not isinstance(data, dict):
            raise ValueError("The vendor source must be a JSON object.")
        if data.get("format") != "checkpoint-export-v1":
            raise ValueError("Unsupported vendor source format.")
        return sanitize_source_attributes(data)

    def sanitize(self, source_text: str) -> str:
        if is_gaia_confd_initial(source_text):
            return sanitize_gaia_confd_text(source_text)
        data = json.loads(source_text)
        return json.dumps(self.sanitize_data(data))
