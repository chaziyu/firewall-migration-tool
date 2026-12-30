"""Certificate and SSL/TLS service profile validation rules."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..common.identity import check_duplicate_names
from ..context import PANValidationContext


def validate_certificates(context: PANValidationContext, collector: PANValidationCollector) -> None:
    certs = context.config.certificates
    for family, items in (
        ("certificate", certs.certificates),
        ("ssl-tls-service-profile", certs.ssl_tls_service_profiles),
    ):
        check_duplicate_names(collector, family, items)


__all__ = ["validate_certificates"]
