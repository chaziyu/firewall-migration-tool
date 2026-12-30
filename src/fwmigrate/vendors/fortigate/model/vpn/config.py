from __future__ import annotations

from pydantic import BaseModel, Field

from .ike import FGIKESettings
from .ipsec import FGIPsecPhase1, FGIPsecPhase2, FGIPsecPolicyPhase1, FGIPsecPolicyPhase2
from .ssl_vpn import FGSSLVPNClient, FGSSLVPNHostCheckSoftware, FGSSLVPNPortal, FGSSLVPNRealm, FGSSLVPNSettings, FGSSLVPNUserBookmark, FGSSLVPNUserGroupBookmark


class FGVPNConfig(BaseModel):
    """Own the vpn source collections."""

    ipsec_phase1: list[FGIPsecPhase1] = Field(default_factory=list)
    ipsec_policy_phase1: list[FGIPsecPolicyPhase1] = Field(default_factory=list)
    ipsec_phase2: list[FGIPsecPhase2] = Field(default_factory=list)
    ipsec_policy_phase2: list[FGIPsecPolicyPhase2] = Field(default_factory=list)
    ssl_vpn_settings: list[FGSSLVPNSettings] = Field(
            default_factory=list
        )
    ssl_vpn_realms: list[FGSSLVPNRealm] = Field(default_factory=list)
    ssl_vpn_clients: list[FGSSLVPNClient] = Field(default_factory=list)
    ssl_vpn_user_bookmarks: list[FGSSLVPNUserBookmark] = Field(default_factory=list)
    ssl_vpn_user_group_bookmarks: list[FGSSLVPNUserGroupBookmark] = Field(default_factory=list)
    ssl_vpn_portals: list[FGSSLVPNPortal] = Field(default_factory=list)
    ssl_vpn_host_check_software: list[FGSSLVPNHostCheckSoftware] = Field(default_factory=list)
    ike_settings: list[FGIKESettings] = Field(default_factory=list)
