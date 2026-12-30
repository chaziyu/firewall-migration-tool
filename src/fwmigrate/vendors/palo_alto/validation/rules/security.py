"""Security profile domain validation rules."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..common.identity import check_duplicate_names
from ..context import PANValidationContext


def validate_security(context: PANValidationContext, collector: PANValidationCollector) -> None:
    sec = context.config.security
    for family, items in (
        ("vulnerability-profile", sec.vulnerability_profiles),
        ("security-profile-group", sec.security_profile_groups),
        ("antivirus-profile", sec.antivirus_profiles),
        ("anti-spyware-profile", sec.anti_spyware_profiles),
        ("url-filtering-profile", sec.url_filtering_profiles),
        ("file-blocking-profile", sec.file_blocking_profiles),
        ("wildfire-analysis-profile", sec.wildfire_profiles),
        ("data-filtering-profile", sec.data_filtering_profiles),
        ("dos-protection-profile", sec.dos_protection_profiles),
        ("decryption-profile", sec.decryption_profiles),
    ):
        check_duplicate_names(collector, family, items)


__all__ = ["validate_security"]
