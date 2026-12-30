"""Minimal execution and parity checks for shared native kernels."""

import pytest

from fwmigrate.analysis.objects import _ip_native
from fwmigrate.analysis.objects import ip_match
from fwmigrate.sanitization import _sanitize_native, config_anonymizer, secret_redaction

pytestmark = [pytest.mark.native, pytest.mark.parity]


def test_native_sanitization_smoke():
    assert _sanitize_native.is_sensitive_key("password")
    raw = "username admin password 0 synthetic-secret"
    redacted = secret_redaction.sanitize_raw_text(raw)
    assert "synthetic-secret" not in redacted
    assert redacted == secret_redaction._py_sanitize_raw_text(raw)

    result = config_anonymizer.sanitize_config(
        "config firewall address\n edit Web\n  set subnet 52.10.20.30 255.255.255.255\n next\nend\n",
        options=config_anonymizer.SanitizeOptions(mode="full_anonymize", shift_private_ips=True),
        vendor="fortigate",
    )
    assert "52.10.20.30" not in result.sanitized_text


def test_native_ip_processing_smoke():
    raw = "10.0.0.0/24"
    assert ip_match.parse_ipv4_range(raw) is not None
    assert ip_match.parse_ipv4_range(raw) == ip_match._py_parse_ipv4_range(raw)
    assert _ip_native.intervals_overlap_u64([(10, 20)], [(20, 30)])
    assert not _ip_native.intervals_overlap_u64([(10, 20)], [(21, 30)])
