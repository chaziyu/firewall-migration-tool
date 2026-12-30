"""Cisco FTD site-to-site VPN models."""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from ..base import CiscoFTDReference, CiscoFTDSourceRecord

class CiscoFTDS2SIKESettings(CiscoFTDSourceRecord):
    ike_policies: Optional[List[CiscoFTDReference]] = None
    ikev1_policies: Optional[List[CiscoFTDReference]] = None
    ikev2_policies: Optional[List[CiscoFTDReference]] = None
    ikev1_authentication_type: Optional[str] = None
    ikev2_authentication_type: Optional[str] = None
    ikev1_certificate: Optional[CiscoFTDReference] = None
    ikev2_certificate: Optional[CiscoFTDReference] = None
    ikev1_automatic_psk_length: Optional[int] = None
    ikev2_automatic_psk_length: Optional[int] = None
    ikev2_hex_psk_only: Optional[bool] = None
    certificates: Optional[List[CiscoFTDReference]] = None
    psk_present: Optional[bool] = None

class CiscoFTDS2SIPsecSettings(CiscoFTDSourceRecord):
    ipsec_proposals: Optional[List[CiscoFTDReference]] = None
    ikev1_ipsec_proposals: Optional[List[CiscoFTDReference]] = None
    ikev2_ipsec_proposals: Optional[List[CiscoFTDReference]] = None
    pfs_enabled: Optional[bool] = None
    pfs_group: Optional[int] = None
    lifetime_seconds: Optional[int] = None
    lifetime_kilobytes: Optional[int] = None
    ikev2_mode: Optional[str] = None
    crypto_map_type: Optional[str] = None
    do_not_fragment_policy: Optional[str] = None
    enable_rri: Optional[bool] = None
    enable_sa_strength_enforcement: Optional[bool] = None
    tfc_packets: Optional[Dict[str, Any]] = None
    validate_incoming_icmp_error_message: Optional[bool] = None

class CiscoFTDS2SAdvancedSettings(CiscoFTDSourceRecord):
    ike_keepalive_settings: Optional[Dict[str, Any]] = None
    advanced_ike_settings: Optional[Dict[str, Any]] = None
    advanced_ipsec_settings: Optional[Dict[str, Any]] = None
    advanced_tunnel_settings: Optional[Dict[str, Any]] = None

class CiscoFTDS2SVPNTopology(CiscoFTDSourceRecord): pass

class CiscoFTDS2SVPNEndpoint(CiscoFTDSourceRecord):
    device: Optional[CiscoFTDReference] = None
    interface: Optional[CiscoFTDReference] = None
    vti: Optional[CiscoFTDReference] = None
    protected_networks: Optional[List[CiscoFTDReference]] = None
    peer_type: Optional[str] = None
    connection_type: Optional[str] = None
    extranet: Optional[bool] = None
    extranet_info: Optional[Dict[str, Any]] = None
    peer_ip_address: Optional[str] = None
    local_identity_type: Optional[str] = None
    local_identity: Optional[str] = None
    local_identity_enabled: Optional[bool] = None
