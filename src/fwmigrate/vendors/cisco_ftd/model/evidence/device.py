"""Typed projections for archived device identity candidates."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class CiscoFTDArchivedDeviceRecordEvidence(BaseModel):
    """One policy's archived device and HA identity candidates."""

    model_config = ConfigDict(extra="allow")

    device_uuid: str | None = None
    policy_source_id: str | None = None
    ha_record_uuid: str | None = None
    serial_candidate: str | None = None
    default_router: str | None = None
    clustered: str | None = None
    state: str | None = None


class CiscoFTDArchivedInterfaceEvidence(BaseModel):
    """Identity references observed on one archived interface."""

    model_config = ConfigDict(extra="allow")

    source_id: str | None = None
    device_uuid: str | None = None
    domain_uuid: str | None = None
    zone_uuid: str | None = None


class CiscoFTDArchivedHAEvidence(BaseModel):
    """A sanitized archived HA row and its unverified references."""

    model_config = ConfigDict(extra="allow")

    source_id: str | None = None
    name: str | None = None
    primary_uuid: str | None = None
    original_primary_uuid: str | None = None
    secondary_uuids: list[str] | None = None
    state: str | None = None
    size: int | None = None
    bootstrap_complete: int | None = None
    policy_ref: dict[str, Any] | None = None


class CiscoFTDArchivedDomainEvidence(BaseModel):
    """A sanitized archived domain row with candidate links preserved."""

    model_config = ConfigDict(extra="allow")

    source_id: str | None = None
    name: str | None = None
    description: str | None = None
    parent_uuid: str | None = None
    qualified_name: str | None = None
    parent_uuid_field: str | None = None
    parent_candidate: dict[str, Any] | None = None
    hierarchy_id_candidates: list[dict[str, Any]] | None = None
    manager_domain_candidates: list[dict[str, Any]] | None = None


class CiscoFTDDeviceOwnershipCandidate(BaseModel):
    """Cross-plane candidates; none of these establish live ownership."""

    model_config = ConfigDict(extra="allow")

    device_uuid: str
    status: str
    policy_ids: list[str] = Field(default_factory=list)
    interfaces: list[dict[str, Any]] = Field(default_factory=list)
    ha_associations: list[dict[str, Any]] = Field(default_factory=list)
    policy_ha_candidates: list[dict[str, Any]] = Field(default_factory=list)
    manager_sensor_observed: bool = False
    manager_links: list[dict[str, Any]] = Field(default_factory=list)
    revision_policy_candidates: list[dict[str, Any]] = Field(default_factory=list)
    revision_applicability_verified: bool = False


class CiscoFTDArchivedDeviceEvidence(BaseModel):
    """Selected deployment evidence, retaining unprojected safe fields."""

    model_config = ConfigDict(extra="allow")

    device_uuid_candidate: str | None = None
    identity_status: str | None = None
    policy_device_uuids: list[str] = Field(default_factory=list)
    interface_device_uuids: list[str] = Field(default_factory=list)
    ha_records: list[CiscoFTDArchivedHAEvidence] = Field(default_factory=list)
    domain_records: list[CiscoFTDArchivedDomainEvidence] = Field(default_factory=list)
    device_records: list[CiscoFTDArchivedDeviceRecordEvidence] = Field(default_factory=list)
    interface_records: list[CiscoFTDArchivedInterfaceEvidence] = Field(default_factory=list)
    issues: dict[str, int] = Field(default_factory=dict)


class CiscoFTDDeviceIdentityEvidence(BaseModel):
    """Presentation identity candidates derived from archived and local evidence."""

    model_config = ConfigDict(extra="allow")

    source: str | None = None
    status: str | None = None
    management_ip: str | None = None
    model: str | None = None
    firmware: str | None = None
    serial_number: str | None = None
    ha_configured: bool | None = None
    ha_role: str | None = None
    snort3_enabled: bool | None = None
    ownership_crosswalk: list[CiscoFTDDeviceOwnershipCandidate] = Field(default_factory=list)
