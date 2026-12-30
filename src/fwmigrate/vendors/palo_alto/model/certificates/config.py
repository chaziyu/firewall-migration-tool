from __future__ import annotations

from pydantic import BaseModel, Field

from .certificate import PANCertificate, PANCertificateProfile, PANSSLTLSServiceProfile


class PANCertificateConfig(BaseModel):
    """Aggregate of extracted PAN-OS certificate domain source models."""

    certificates: list[PANCertificate] = Field(default_factory=list)
    certificate_profiles: list[PANCertificateProfile] = Field(default_factory=list)
    ssl_tls_service_profiles: list[PANSSLTLSServiceProfile] = Field(default_factory=list)
