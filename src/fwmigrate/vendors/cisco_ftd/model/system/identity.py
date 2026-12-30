"""Cisco FMC users, roles, and identity realms."""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from ..base import CiscoFTDReference, CiscoFTDSourceRecord

class CiscoFTDFMCUserRole(CiscoFTDSourceRecord):
    description: Optional[str] = None
    predefined: Optional[bool] = None
    custom: Optional[bool] = None
    menu_permissions: Optional[Any] = None
    system_permissions: Optional[Any] = None
    role_escalation: Optional[Any] = None
    other_permissions: Optional[Any] = None

class CiscoFTDFMCUser(CiscoFTDSourceRecord):
    username: Optional[str] = None
    enabled: Optional[bool] = None
    authentication_type: Optional[str] = None
    authentication_source: Optional[CiscoFTDReference] = None
    roles: Optional[List[CiscoFTDReference]] = None
    external_identity: Optional[Any] = None

class CiscoFTDRealm(CiscoFTDSourceRecord):
    realm_type: Optional[str] = None
    enabled: Optional[bool] = None
    hidden: Optional[bool] = None
    description: Optional[str] = None
    directory_configurations: Optional[List[Any]] = None
    base_dn: Optional[str] = None
    group_dn: Optional[str] = None
    group_attribute: Optional[str] = None
    ad_primary_domain: Optional[str] = None
    included_users: Optional[List[str]] = None
    excluded_users: Optional[List[str]] = None
    included_groups: Optional[List[str]] = None
    excluded_groups: Optional[List[str]] = None
    identity_provider: Optional[str] = None
    idp_settings: Optional[Dict[str, Any]] = None
    synchronization_settings: Optional[Dict[str, Any]] = None

class CiscoFTDRealmUserGroup(CiscoFTDSourceRecord):
    realm: Optional[CiscoFTDReference] = None
    external_id: Optional[str] = None
    distinguished_name: Optional[str] = None
    synchronized: Optional[bool] = None
    resolved: Optional[bool] = None
    for_policy: Optional[bool] = None
    last_synced: Optional[Any] = None

class CiscoFTDRealmUser(CiscoFTDSourceRecord):
    realm: Optional[CiscoFTDReference] = None
    username: Optional[str] = None
    external_id: Optional[str] = None
    distinguished_name: Optional[str] = None
    synchronized: Optional[bool] = None
    resolved: Optional[bool] = None
    for_policy: Optional[bool] = None
    last_synced: Optional[Any] = None
    groups: Optional[List[CiscoFTDReference]] = None

class CiscoFTDLocalRealmUser(CiscoFTDSourceRecord):
    username: Optional[str] = None
    realm: Optional[CiscoFTDReference] = None
    enabled: Optional[bool] = None
    groups: Optional[List[CiscoFTDReference]] = None
    password_configured: Optional[bool] = None
