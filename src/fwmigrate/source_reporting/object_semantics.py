"""Shared vocabulary for source object interpretation and reporting."""

from dataclasses import dataclass
from enum import Enum


class AddressKind(str, Enum):
    IP_HOST = "ip_host"
    IP_SUBNET = "ip_subnet"
    IP_RANGE = "ip_range"
    IP_WILDCARD = "ip_wildcard"
    FQDN = "fqdn"
    WILDCARD_FQDN = "wildcard_fqdn"
    INTERFACE_SUBNET = "interface_subnet"
    DYNAMIC = "dynamic"
    GEOGRAPHY = "geography"
    MAC = "mac"
    ROUTE_TAG = "route_tag"
    SPECIAL = "special"
    VENDOR_SPECIFIC = "vendor_specific"
    UNKNOWN = "unknown"


class ValueOrigin(str, Enum):
    EXPLICIT = "explicit"
    VENDOR_DEFAULT = "vendor_default"
    INFERRED = "inferred"
    INHERITED = "inherited"
    UNKNOWN = "unknown"


class DefinitionStatus(str, Enum):
    VALID = "valid"
    INVALID = "invalid"
    INCOMPLETE = "incomplete"
    AMBIGUOUS = "ambiguous"
    UNSUPPORTED = "unsupported"
    UNVERIFIED = "unverified"


class ResolutionStatus(str, Enum):
    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"
    RUNTIME_DEPENDENT = "runtime_dependent"
    NOT_APPLICABLE = "not_applicable"
    UNVERIFIED = "unverified"


@dataclass(frozen=True, slots=True)
class AddressSemantics:
    address_kind: AddressKind
    effective_vendor_type: str | None
    normalized_value: str | None
    source_value: str | None
    type_origin: ValueOrigin
    definition_status: DefinitionStatus
    resolution_status: ResolutionStatus = ResolutionStatus.NOT_APPLICABLE
    evidence_ids: tuple[str, ...] = ()
    literal_ip_family: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "source_type": self.effective_vendor_type if self.type_origin is ValueOrigin.EXPLICIT else None,
            "address_kind": self.address_kind.value,
            "effective_vendor_type": self.effective_vendor_type,
            "normalized_value": self.normalized_value,
            "source_value": self.source_value,
            "type_origin": self.type_origin.value,
            "definition_status": self.definition_status.value,
            "resolution_status": self.resolution_status.value,
            "evidence_ids": list(self.evidence_ids),
            "literal_ip_family": self.literal_ip_family,
        }
