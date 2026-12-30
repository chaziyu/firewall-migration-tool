from __future__ import annotations

from pydantic import BaseModel, Field

from .hip import PANHIPObject, PANHIPProfile
from .profiles import (
    PANAntiSpywareProfile,
    PANAntivirusProfile,
    PANDataFilteringProfile,
    PANDecryptionProfile,
    PANDoSProtectionProfile,
    PANFileBlockingProfile,
    PANSSLDecryptSetting,
    PANSecurityProfileGroup,
    PANURLFilteringProfile,
    PANVulnerabilityProfile,
    PANWildFireProfile,
)


class PANSecurityConfig(BaseModel):
    """Aggregate of extracted PAN-OS security profile domain source models."""

    vulnerability_profiles: list[PANVulnerabilityProfile] = Field(default_factory=list)
    security_profile_groups: list[PANSecurityProfileGroup] = Field(default_factory=list)
    antivirus_profiles: list[PANAntivirusProfile] = Field(default_factory=list)
    anti_spyware_profiles: list[PANAntiSpywareProfile] = Field(default_factory=list)
    url_filtering_profiles: list[PANURLFilteringProfile] = Field(default_factory=list)
    file_blocking_profiles: list[PANFileBlockingProfile] = Field(default_factory=list)
    wildfire_profiles: list[PANWildFireProfile] = Field(default_factory=list)
    data_filtering_profiles: list[PANDataFilteringProfile] = Field(default_factory=list)
    dos_protection_profiles: list[PANDoSProtectionProfile] = Field(default_factory=list)
    decryption_profiles: list[PANDecryptionProfile] = Field(default_factory=list)
    ssl_decrypt_settings: list[PANSSLDecryptSetting] = Field(default_factory=list)
    hip_objects: list[PANHIPObject] = Field(default_factory=list)
    hip_profiles: list[PANHIPProfile] = Field(default_factory=list)
