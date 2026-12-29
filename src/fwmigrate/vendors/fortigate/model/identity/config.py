from __future__ import annotations

from pydantic import BaseModel, Field

from .authentication import FGAuthPolicy, FGAuthenticationRule, FGAuthenticationScheme
from .endpoint import FGFCTEMSEntry
from .fortitoken import FGFortiToken
from .fsso import FGFSSOGroup, FGFSSOPollingEntry, FGFSSOServer
from .ldap import FGLDAPServer
from .nac import FGNACPolicy
from .password_policy import FGPasswordPolicy, FGSystemPasswordPolicy
from .radius import FGRADIUSServer
from .saml import FGSAMLServer
from .tacacs import FGTACACSServer
from .user import FGGuestUser, FGLocalUser, FGUserGroup, FGUserSettings


class FGIdentityConfig(BaseModel):
    """Own the identity source collections."""

    authentication_rules: list[FGAuthenticationRule] = Field(default_factory=list)
    authentication_schemes: list[FGAuthenticationScheme] = Field(default_factory=list)
    nac_policies: list[FGNACPolicy] = Field(default_factory=list)
    local_users: list[FGLocalUser] = Field(default_factory=list)
    user_groups: list[FGUserGroup] = Field(default_factory=list)
    fsso_groups: list[FGFSSOGroup] = Field(default_factory=list)
    auth_policies: list[FGAuthPolicy] = Field(default_factory=list)
    forticlient_ems_entries: list[FGFCTEMSEntry] = Field(default_factory=list)
    ldap_servers: list[FGLDAPServer] = Field(default_factory=list)
    radius_servers: list[FGRADIUSServer] = Field(default_factory=list)
    tacacs_servers: list[FGTACACSServer] = Field(default_factory=list)
    fsso_servers: list[FGFSSOServer] = Field(default_factory=list)
    fsso_polling_entries: list[FGFSSOPollingEntry] = Field(default_factory=list)
    fortitokens: list[FGFortiToken] = Field(default_factory=list)
    user_settings: list[FGUserSettings] = Field(default_factory=list)
    password_policies: list[FGPasswordPolicy] = Field(default_factory=list)
    system_password_policies: list[FGSystemPasswordPolicy] = Field(default_factory=list)
    guest_users: list[FGGuestUser] = Field(default_factory=list)
    saml_servers: list[FGSAMLServer] = Field(default_factory=list)
