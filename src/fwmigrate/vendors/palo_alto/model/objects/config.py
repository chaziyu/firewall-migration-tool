from __future__ import annotations

from pydantic import BaseModel, Field

from .address import PANAddress, PANAddressGroup, PANRegion
from .application import PANApplicationGroup, PANCustomApplication
from .external_list import (
    PANCustomThreat,
    PANCustomURLCategory,
    PANDataPattern,
    PANDeviceObject,
    PANExternalList,
)
from .schedule import PANSchedule
from .service import PANService, PANServiceGroup
from .tag import PANTag


class PANObjectConfig(BaseModel):
    """Aggregate of extracted PAN-OS object domain source models."""

    tags: list[PANTag] = Field(default_factory=list)
    addresses: list[PANAddress] = Field(default_factory=list)
    address_groups: list[PANAddressGroup] = Field(default_factory=list)
    services: list[PANService] = Field(default_factory=list)
    service_groups: list[PANServiceGroup] = Field(default_factory=list)
    schedules: list[PANSchedule] = Field(default_factory=list)
    application_groups: list[PANApplicationGroup] = Field(default_factory=list)
    custom_applications: list[PANCustomApplication] = Field(default_factory=list)
    regions: list[PANRegion] = Field(default_factory=list)
    external_lists: list[PANExternalList] = Field(default_factory=list)
    custom_url_categories: list[PANCustomURLCategory] = Field(default_factory=list)
    data_patterns: list[PANDataPattern] = Field(default_factory=list)
    custom_threats: list[PANCustomThreat] = Field(default_factory=list)
    device_objects: list[PANDeviceObject] = Field(default_factory=list)
