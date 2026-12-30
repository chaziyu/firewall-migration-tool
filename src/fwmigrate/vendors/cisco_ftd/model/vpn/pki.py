"""Cisco FTD certificate and enrollment models."""

from __future__ import annotations
from typing import Any, Dict, Optional
from ..base import CiscoFTDReference, CiscoFTDSourceRecord

class CiscoFTDCertificate(CiscoFTDSourceRecord):
    certificate_type: Optional[str] = None
    source_collection: Optional[str] = None
    issuer: Optional[Any] = None
    subject: Optional[Any] = None
    validity: Optional[Dict[str, Any]] = None
    certificate_metadata: Optional[Dict[str, Any]] = None
    private_key_present: Optional[bool] = None

class CiscoFTDCertificateMap(CiscoFTDSourceRecord):
    conditions: Optional[Any] = None
    connection_profile: Optional[CiscoFTDReference] = None
    group_policy: Optional[CiscoFTDReference] = None

class CiscoFTDCertificateEnrollment(CiscoFTDSourceRecord): pass
