"""Selected-revision metadata; never infer live state or physical identity."""
from __future__ import annotations

from collections import Counter
import re
from uuid import UUID

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text

_DESCRIPTION_SENSITIVE = re.compile(
    r"password|passwd|secret|token|credential|private.?key|community|passphrase|"
    r"\b(?:psk|hash|api.?key|authorization|bearer)\b|://|[\x00-\x1f\x7f]", re.I
)


def safe_backup_description(text):
    """Keep bounded, unambiguous descriptions without credential-like content."""
    if (not isinstance(text, str) or not text or len(text) > 1024 or text[0] in "=+-@"
            or _DESCRIPTION_SENSITIVE.search(text)
            or re.search(r"\b(?=\w{24,}\b)(?=\w*\d)(?=\w*[A-Za-z])\w+", text)
            or sanitize_raw_text(text) != text):
        return None
    return text


def canonical_uuid(value):
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except ValueError:
        return None


def bounded_text(value):
    if isinstance(value, str) and len(value) <= 1024:
        return sanitize_raw_text(value)
    return None


class DeploymentMetadata:
    """Collect only explicitly observed fields in one deployment."""

    def __init__(self):
        self.policy_device_ids = set()
        self.interface_device_ids = set()
        self.ha_records = []
        self.domains = []
        self.device_records = []
        self.interface_records = []
        self.issues = Counter()

    def observe(self, kind, data, source_id):
        if kind in {"NGFWPolicy", "NGFWInterface"}:
            uid = canonical_uuid(data.get("deviceUuid"))
            if uid:
                target = self.policy_device_ids if kind == "NGFWPolicy" else self.interface_device_ids
                target.add(uid)
            elif kind == "NGFWPolicy":
                self.issues["missing_policy_device_uuid"] += 1
            if kind == "NGFWInterface":
                self.interface_records.append({"source_id": source_id, "device_uuid": uid,
                    "domain_uuid": canonical_uuid(data.get("domainUuid")),
                    "zone_uuid": canonical_uuid(data.get("securityZoneUuid"))})
            if kind == "NGFWPolicy":
                self.device_records.append({
                    "device_uuid": uid, "policy_source_id": source_id,
                    "serial_candidate": bounded_text(data.get("containerSerialNo")),
                    "default_router": bounded_text(data.get("defaultRouter")),
                    "clustered": data.get("isClustered") if data.get("isClustered") in ("true", "false") else None,
                    "state": "ARCHIVED_UNVERIFIED",
                })
        elif kind == "NGFWHA":
            primary = canonical_uuid(data.get("primary_device"))
            original = canonical_uuid(data.get("original_primary_device"))
            members = data.get("secondary_devices")
            secondary = None
            if isinstance(members, list) and len(members) <= 256:
                values = [canonical_uuid(value) for value in members]
                if all(value is not None for value in values):
                    secondary = values
            if not primary or secondary is None:
                self.issues["incomplete_ha_record"] += 1
            self.ha_records.append({
                "source_id": source_id, "name": bounded_text(data.get("name")),
                "primary_uuid": primary, "original_primary_uuid": original,
                "secondary_uuids": secondary, "state": "ARCHIVED_UNVERIFIED",
            })
        elif kind == "Domain":
            self.domains.append({
                "source_id": source_id, "name": bounded_text(data.get("name")),
                "parent_uuid": canonical_uuid(data.get("parent_domain")),
                "qualified_name": bounded_text(data.get("qualified_name")),
            })

    def project(self):
        # A unique policy device UUID is a candidate only. Extra interface
        # devices remain a conflict even when one interface corroborates it.
        candidate = next(iter(self.policy_device_ids)) if len(self.policy_device_ids) == 1 else None
        conflict = bool(candidate and self.interface_device_ids and self.interface_device_ids != {candidate})
        if conflict:
            self.issues["policy_interface_device_mismatch"] = 1
            # An unrelated interface set cannot corroborate the policy device.
            if candidate not in self.interface_device_ids:
                candidate = None
        elif len(self.policy_device_ids) > 1:
            self.issues["multiple_policy_devices"] = 1
        return {
            "device_uuid_candidate": candidate,
            "identity_status": ("CANDIDATE_WITH_INTERFACE_CONFLICT" if candidate and conflict
                                else "CANDIDATE" if candidate else "UNVERIFIED"),
            "policy_device_uuids": sorted(self.policy_device_ids),
            "interface_device_uuids": sorted(self.interface_device_ids),
            "ha_records": self.ha_records,
            "domain_records": self.domains,
            "device_records": self.device_records,
            "interface_records": self.interface_records,
            "issues": dict(self.issues),
        }
