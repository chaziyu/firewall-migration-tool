"""PAN-OS certificates domain section specifications."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.certificates.certificate import (
    PANCertificate,
    PANCertificateProfile,
    PANSSLTLSServiceProfile,
)

from ..common import extract_named, extract_structured
from ..registry import section_spec

SECTIONS = (
    section_spec(
        "certificate",
        (("certificate", "entry"),),
        "certificates.certificates",
        model_type=PANCertificate,
        scalar=(
            "common-name", "algorithm", "ca", "expiry-epoch", "not-valid-before",
            "not-valid-after", "subject", "issuer", "public-key", "private-key",
        ),
        field_map={
            "common-name": "common_name", "expiry-epoch": "expiry_epoch",
            "not-valid-before": "not_valid_before", "not-valid-after": "not_valid_after",
            "public-key": "public_key", "private-key": "private_key_configured",
        },
        extractor=extract_named(PANCertificate, secret_fields=("private_key_configured",)),
    ),
    section_spec(
        "ssl_tls_service_profile",
        (("ssl-tls-service-profile", "entry"),),
        "certificates.ssl_tls_service_profiles",
        model_type=PANSSLTLSServiceProfile,
        scalar=("certificate",),
        nested=("protocol-settings",),
        field_map={"protocol-settings": "protocol_settings"},
        extractor=extract_structured(PANSSLTLSServiceProfile, dict_fields={"protocol-settings": "protocol_settings"}),
    ),
    section_spec(
        "certificate_profile",
        (("certificate-profile", "entry"),),
        "certificates.certificate_profiles",
        model_type=PANCertificateProfile,
        scalar=("domain", "use-crl", "use-ocsp", "crl-receive-timeout", "ocsp-receive-timeout", "cert-status-timeout"),
        nested=("username-field", "CA"),
        field_map={
            "username-field": "username_field", "use-crl": "use_crl", "use-ocsp": "use_ocsp",
            "crl-receive-timeout": "crl_receive_timeout", "ocsp-receive-timeout": "ocsp_receive_timeout",
            "cert-status-timeout": "cert_status_timeout", "CA": "ca_certificates",
        },
        extractor=extract_structured(
            PANCertificateProfile,
            dict_fields={"username-field": "username_field"},
            entry_list_fields={"CA": "ca_certificates"},
        ),
    ),
)
