"""Additive, stable address metadata shared by report transports."""

import hashlib
import json
from typing import Any

from pydantic import BaseModel, Field

from fwmigrate.analysis.objects.semantics import AddressKind, AddressSemantics, DefinitionStatus, ResolutionStatus, ValueOrigin


class AddressPresentation(BaseModel):
    schema_version: int = 1
    object_id: str
    vendor: str
    name: str
    scope_id: str | None = None
    source_section: str | None = None
    source_path: str | None = None
    source_type: str | None = None
    source_value: str | None = None
    effective_vendor_type: str | None = None
    address_kind: AddressKind
    normalized_value: str | None = None
    configured_family: str | None = None
    literal_ip_family: str | None = None
    type_origin: ValueOrigin
    definition_status: DefinitionStatus
    resolution_status: ResolutionStatus
    evidence_ids: list[str] = Field(default_factory=list)
    selector_interface: str | None = None
    associated_interface: str | None = None


def address_object_id(identity: tuple[Any, ...]) -> str:
    encoded = json.dumps(identity, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def project_address(
    *,
    vendor: str,
    identity: tuple[Any, ...],
    name: str,
    scope_id: str | None,
    source_section: str,
    source_path: str | None,
    source_type: str | None,
    configured_family: str | None,
    semantics: AddressSemantics,
    selector_interface: str | None = None,
    associated_interface: str | None = None,
) -> dict[str, Any]:
    return AddressPresentation(
        object_id=address_object_id(identity),
        vendor=vendor,
        name=name,
        scope_id=scope_id,
        source_section=source_section,
        source_path=source_path,
        source_type=source_type,
        source_value=semantics.source_value,
        effective_vendor_type=semantics.effective_vendor_type,
        address_kind=semantics.address_kind,
        normalized_value=semantics.normalized_value,
        configured_family=configured_family,
        literal_ip_family=semantics.literal_ip_family,
        type_origin=semantics.type_origin,
        definition_status=semantics.definition_status,
        resolution_status=semantics.resolution_status,
        evidence_ids=list(semantics.evidence_ids),
        selector_interface=selector_interface,
        associated_interface=associated_interface,
    ).model_dump(mode="json")
