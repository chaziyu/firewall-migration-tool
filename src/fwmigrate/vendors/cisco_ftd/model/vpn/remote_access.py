"""Cisco FTD remote access VPN models."""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from ..base import CiscoFTDReference, CiscoFTDSourceRecord

class CiscoFTDGroupPolicy(CiscoFTDSourceRecord):
    vpn_access: Optional[Any] = None
    protocols: Optional[Any] = None
    connection_settings: Optional[Dict[str, Any]] = None
    dns_servers: Optional[List[Any]] = None
    wins_servers: Optional[List[Any]] = None
    domain_name: Optional[str] = None
    realm: Optional[CiscoFTDReference] = None
    aaa_server_group: Optional[CiscoFTDReference] = None
    address_pools: Optional[List[CiscoFTDReference]] = None
    split_tunnel: Optional[List[CiscoFTDReference]] = None
    split_tunnel_policy: Optional[Any] = None
    split_tunnel_networks: Optional[List[CiscoFTDReference]] = None
    split_dns: Optional[Any] = None
    split_tunnel_acl: Optional[CiscoFTDReference] = None
    secure_client: Optional[List[CiscoFTDReference]] = None
    session_settings: Optional[Dict[str, Any]] = None
    simultaneous_logins: Optional[int] = None

class CiscoFTDAddressPool(CiscoFTDSourceRecord):
    address_family: Optional[str] = None
    source_representation: Optional[Any] = None
    start_address: Optional[str] = None
    end_address: Optional[str] = None
    override_metadata: Optional[Dict[str, Any]] = None
    address_reuse_delay: Optional[int] = None

class CiscoFTDRAVPNIPsecSettings(CiscoFTDSourceRecord):
    ikev2_settings: Optional[Dict[str, Any]] = None
    ipsec_settings: Optional[Dict[str, Any]] = None
    nat_keepalive: Optional[Dict[str, Any]] = None

class CiscoFTDLDAPAttributeMap(CiscoFTDSourceRecord): pass

class CiscoFTDRAVPNLoadBalanceSettings(CiscoFTDSourceRecord): pass

class CiscoFTDRAVPNAddressAssignmentSettings(CiscoFTDSourceRecord):
    address_pools: Optional[List[CiscoFTDReference]] = None
    assignment_method: Optional[Any] = None
    allow_reuse: Optional[bool] = None
    reuse_delay: Optional[int] = None
    external_assignment: Optional[CiscoFTDReference] = None
    use_authorization_server_for_ipv4: Optional[bool] = None
    use_authorization_server_for_ipv6: Optional[bool] = None
    use_dhcp: Optional[bool] = None
    use_internal_address_pool_for_ipv4: Optional[bool] = None
    use_internal_address_pool_for_ipv6: Optional[bool] = None

class CiscoFTDSecureClientSettings(CiscoFTDSourceRecord):
    packages: Optional[List[CiscoFTDReference]] = None
    profiles: Optional[List[CiscoFTDReference]] = None

class CiscoFTDRAVPNIPsecCryptoMap(CiscoFTDSourceRecord): pass

class CiscoFTDRAVPNPolicy(CiscoFTDSourceRecord):
    target_devices: Optional[List[CiscoFTDReference]] = None
    access_interfaces: Optional[List[CiscoFTDReference]] = None
    certificates: Optional[List[CiscoFTDReference]] = None
    certificate_maps: Optional[List[CiscoFTDReference]] = None
    certificate_map_settings: Optional[List[Dict[str, Any]]] = None
    connection_profiles: Optional[List[CiscoFTDReference]] = None
    group_policies: Optional[List[CiscoFTDReference]] = None
    address_pools: Optional[List[CiscoFTDReference]] = None
    realms: Optional[List[CiscoFTDReference]] = None
    ssl_tls_settings: Optional[Dict[str, Any]] = None
    dtls_settings: Optional[Dict[str, Any]] = None
    session_settings: Optional[Dict[str, Any]] = None

class CiscoFTDRAVPNConnectionProfile(CiscoFTDSourceRecord):
    parent_policy_id: Optional[str] = None
    parent_policy_name: Optional[str] = None
    alias: Optional[Any] = None
    group_url: Optional[Any] = None
    enabled: Optional[bool] = None
    authentication_method: Optional[str] = None
    realm: Optional[CiscoFTDReference] = None
    authentication_server: Optional[CiscoFTDReference] = None
    authorization: Optional[CiscoFTDReference] = None
    accounting_server: Optional[CiscoFTDReference] = None
    address_assignment: Optional[Any] = None
    address_pools: Optional[List[CiscoFTDReference]] = None
    default_group_policy: Optional[CiscoFTDReference] = None
    certificates: Optional[List[CiscoFTDReference]] = None
    certificate_maps: Optional[List[CiscoFTDReference]] = None
    connection_settings: Optional[Dict[str, Any]] = None
