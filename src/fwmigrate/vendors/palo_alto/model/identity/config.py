from __future__ import annotations

from pydantic import BaseModel, Field

from .authentication import (
    PANAuthenticationProfile,
    PANAuthenticationSequence,
    PANKerberosServerProfile,
    PANLDAPServerProfile,
    PANMFAServerProfile,
    PANRadiusServerProfile,
    PANSAMLIdPServerProfile,
    PANTACPlusServerProfile,
)
from .users import (
    PANDynamicUserGroup,
    PANGroupMapping,
    PANLocalUser,
    PANLocalUserGroup,
    PANUserIDAgent,
    PANUserIDSetting,
)


class PANIdentityConfig(BaseModel):
    """Aggregate of extracted PAN-OS identity and authentication domain models."""

    local_users: list[PANLocalUser] = Field(default_factory=list)
    local_user_groups: list[PANLocalUserGroup] = Field(default_factory=list)
    group_mappings: list[PANGroupMapping] = Field(default_factory=list)
    dynamic_user_groups: list[PANDynamicUserGroup] = Field(default_factory=list)
    user_id_agents: list[PANUserIDAgent] = Field(default_factory=list)
    user_id_settings: list[PANUserIDSetting] = Field(default_factory=list)
    authentication_profiles: list[PANAuthenticationProfile] = Field(default_factory=list)
    authentication_sequences: list[PANAuthenticationSequence] = Field(default_factory=list)
    radius_server_profiles: list[PANRadiusServerProfile] = Field(default_factory=list)
    ldap_server_profiles: list[PANLDAPServerProfile] = Field(default_factory=list)
    tacplus_server_profiles: list[PANTACPlusServerProfile] = Field(default_factory=list)
    kerberos_server_profiles: list[PANKerberosServerProfile] = Field(default_factory=list)
    saml_idp_server_profiles: list[PANSAMLIdPServerProfile] = Field(default_factory=list)
    mfa_server_profiles: list[PANMFAServerProfile] = Field(default_factory=list)
