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


def interface_attribute_evidence(value):
    """Keep explicit interface domain and modification metadata without assigning ownership."""
    if not isinstance(value, dict):
        return None
    result = {}
    domain = value.get("domain")
    if isinstance(domain, dict):
        if uid := canonical_uuid(domain.get("uuid")):
            result["domain_uuid"] = uid
        if literal := safe_backup_description(domain.get("literal")):
            result["domain_literal"] = literal
    timestamp = value.get("lastModifiedTime")
    if type(timestamp) is int and 0 <= timestamp < 2**63:
        result["last_modified_time_native"] = timestamp
    return result or None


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
                    "ha_record_uuid": canonical_uuid(data.get("ngfwHA")),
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
            native = {}
            for key in ("size", "bootstrap_complete"):
                value = data.get(key)
                if type(value) is int and -(2**31) <= value < 2**32:
                    native[key] = value
            refs = data.get("policy_ref")
            if isinstance(refs, dict):
                entries = []
                for key, row in list(refs.items())[:256]:
                    key_uuid = canonical_uuid(key)
                    value_uuid = canonical_uuid(row.get("uuid")) if isinstance(row, dict) else None
                    if key_uuid and value_uuid:
                        entries.append({"key_uuid": key_uuid, "uuid": value_uuid})
                native["policy_ref"] = {"entries": entries, "observed_count": len(refs),
                                        "unverified_count": len(refs) - len(entries)}
            self.ha_records.append({
                "source_id": source_id, "name": bounded_text(data.get("name")),
                "primary_uuid": primary, "original_primary_uuid": original,
                "secondary_uuids": secondary, "state": "ARCHIVED_UNVERIFIED", **native,
            })
        elif kind == "Domain":
            self.domains.append({
                "source_id": source_id, "name": bounded_text(data.get("name")),
                **({"description": safe_backup_description(data.get("description"))} if "description" in data else {}),
                "parent_uuid": canonical_uuid(data.get("parent_domain")),
                "qualified_name": bounded_text(data.get("qualified_name")),
                **({"parent_uuid_field": canonical_uuid(data.get("parentUuid"))} if "parentUuid" in data else {}),
            })

    def project(self):
        domain_counts = Counter(row["source_id"] for row in self.domains if row.get("source_id"))
        domain_names = {row["source_id"]: row.get("name") for row in self.domains if row.get("source_id")}
        for row in self.domains:
            parent = row.get("parent_uuid")
            if parent:
                count = domain_counts[parent]
                row["parent_candidate"] = {
                    "status": "SELF_REFERENCE" if parent == row.get("source_id") else
                              "AMBIGUOUS" if count > 1 else "ID_CANDIDATE" if count else "NOT_OBSERVED",
                    "candidate_count": count,
                }
                if parent != row.get("source_id") and count == 1 and domain_names.get(parent):
                    row["parent_candidate"]["name"] = domain_names[parent]
        devices = Counter(row.get("device_uuid") for row in self.device_records if row.get("device_uuid"))
        policies = Counter(row.get("policy_source_id") for row in self.device_records if row.get("policy_source_id"))
        pairs = Counter((row.get("device_uuid"), row.get("policy_source_id")) for row in self.device_records)
        for row in self.ha_records:
            for ref in row.get("policy_ref", {}).get("entries", ()):
                device_count = devices[ref["key_uuid"]]
                policy_count = policies[ref["uuid"]]
                pair_count = pairs[(ref["key_uuid"], ref["uuid"])]
                ref["identity_candidates"] = {
                    "key_device_count": device_count, "value_policy_count": policy_count,
                    "device_policy_pair_count": pair_count,
                    "status": "AMBIGUOUS" if pair_count > 1 else "PAIR_ID_CANDIDATE" if pair_count else "UNVERIFIED",
                }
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
