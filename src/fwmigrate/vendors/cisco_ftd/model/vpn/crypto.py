"""Cisco FTD IKE and IPsec proposal models."""

from __future__ import annotations
from typing import List, Optional
from ..base import CiscoFTDSourceRecord

class CiscoFTDIKEPolicy(CiscoFTDSourceRecord):
    ike_version: Optional[str] = None
    priority: Optional[int] = None
    lifetime_in_seconds: Optional[int] = None
    authentication_method: Optional[str] = None
    encryption: Optional[str] = None
    hash: Optional[str] = None
    diffie_hellman_group: Optional[int] = None
    encryption_algorithms: Optional[List[str]] = None
    integrity_algorithms: Optional[List[str]] = None
    prf_integrity_algorithms: Optional[List[str]] = None
    diffie_hellman_groups: Optional[List[int]] = None

class CiscoFTDIPsecProposal(CiscoFTDSourceRecord):
    ike_version: Optional[str] = None
    esp_encryption: Optional[str] = None
    esp_hash: Optional[str] = None
    encryption_algorithms: Optional[List[str]] = None
    integrity_algorithms: Optional[List[str]] = None
