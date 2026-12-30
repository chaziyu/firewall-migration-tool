from __future__ import annotations

from pydantic import BaseModel, Field

from .administration import (
    PANAdminRole,
    PANAdministrator,
    PANPasswordComplexity,
    PANPasswordProfile,
)
from .settings import (
    PANDeviceSetupSetting,
    PANHAConfig,
    PANSCPServerProfile,
    PANSSHServerProfile,
    PANSystemSettings,
)


class PANSystemConfig(BaseModel):
    """Aggregate of extracted PAN-OS system and administration domain models."""

    administrators: list[PANAdministrator] = Field(default_factory=list)
    admin_roles: list[PANAdminRole] = Field(default_factory=list)
    password_complexities: list[PANPasswordComplexity] = Field(default_factory=list)
    password_profiles: list[PANPasswordProfile] = Field(default_factory=list)
    system_settings: list[PANSystemSettings] = Field(default_factory=list)
    ha_configs: list[PANHAConfig] = Field(default_factory=list)
    device_setup_settings: list[PANDeviceSetupSetting] = Field(default_factory=list)
    scp_server_profiles: list[PANSCPServerProfile] = Field(default_factory=list)
    ssh_server_profiles: list[PANSSHServerProfile] = Field(default_factory=list)
