from __future__ import annotations

from pydantic import BaseModel, Field

from .antivirus import FGAntivirusProfile, FGAntivirusSettings
from .application_control import FGApplicationList
from .dlp import FGDLPRecord
from .dns_filter import FGDNSDomainFilterTable, FGDNSFilterProfile
from .email_filter import FGEmailFilterProfile
from .file_filter import FGFileFilterProfile
from .icap import FGICAPProfile
from .ips import FGIPSDoSProfile, FGIPSSensor, FGIPSSettings
from .profile_group import FGProfileGroup
from .protocol_options import FGProtocolOptionsProfile
from .ssl_ssh import FGSSLSSHProfile
from .virtual_patch import FGVirtualPatchProfile
from .voip import FGVoIPProfile
from .waf import FGWAFProfile
from .web_filter import FGURLFilterTable, FGWebFilterLocalCategory, FGWebFilterLocalRating, FGWebFilterOverride, FGWebFilterProfile, FGWebFilterSearchEngine


class FGSecurityConfig(BaseModel):
    """Own the security source collections."""

    dlp_profiles: list[FGDLPRecord] = Field(default_factory=list)
    dlp_dependencies: list[FGDLPRecord] = Field(default_factory=list)
    protocol_options_profiles: list[FGProtocolOptionsProfile] = Field(default_factory=list)
    ips_dos_profiles: list[FGIPSDoSProfile] = Field(default_factory=list)
    ips_settings: list[FGIPSSettings] = Field(default_factory=list)
    ips_sensors: list[FGIPSSensor] = Field(default_factory=list)
    profile_groups: list[FGProfileGroup] = Field(default_factory=list)
    antivirus_profiles: list[FGAntivirusProfile] = Field(default_factory=list)
    antivirus_settings: list[FGAntivirusSettings] = Field(default_factory=list)
    web_filter_profiles: list[FGWebFilterProfile] = Field(default_factory=list)
    web_filter_search_engines: list[FGWebFilterSearchEngine] = Field(default_factory=list)
    icap_profiles: list[FGICAPProfile] = Field(default_factory=list)
    virtual_patch_profiles: list[FGVirtualPatchProfile] = Field(default_factory=list)
    url_filter_tables: list[FGURLFilterTable] = Field(default_factory=list)
    dns_domain_filter_tables: list[FGDNSDomainFilterTable] = Field(default_factory=list)
    web_filter_local_categories: list[FGWebFilterLocalCategory] = Field(default_factory=list)
    web_filter_local_ratings: list[FGWebFilterLocalRating] = Field(default_factory=list)
    web_filter_overrides: list[FGWebFilterOverride] = Field(default_factory=list)
    dns_filter_profiles: list[FGDNSFilterProfile] = Field(default_factory=list)
    application_lists: list[FGApplicationList] = Field(default_factory=list)
    file_filter_profiles: list[FGFileFilterProfile] = Field(default_factory=list)
    email_filter_profiles: list[FGEmailFilterProfile] = Field(default_factory=list)
    voip_profiles: list[FGVoIPProfile] = Field(default_factory=list)
    waf_profiles: list[FGWAFProfile] = Field(default_factory=list)
    ssl_ssh_profiles: list[FGSSLSSHProfile] = Field(default_factory=list)
