from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANCertificate(PANNamedSourceModel):
    common_name: str | None = None
    algorithm: str | None = None
    ca: str | None = None
    expiry_epoch: str | None = None
    not_valid_before: str | None = None
    not_valid_after: str | None = None
    subject: str | None = None
    issuer: str | None = None
    public_key: str | None = None
    private_key_configured: bool | None = None


class PANCertificateProfile(PANNamedSourceModel):
    username_field: dict[str, Any] | None = None
    domain: str | None = None
    use_crl: str | None = None
    use_ocsp: str | None = None
    crl_receive_timeout: str | None = None
    ocsp_receive_timeout: str | None = None
    cert_status_timeout: str | None = None
    ca_certificates: list[dict[str, Any]] | None = None


class PANSSLTLSServiceProfile(PANNamedSourceModel):
    certificate: str | None = None
    protocol_settings: dict[str, Any] | None = None
