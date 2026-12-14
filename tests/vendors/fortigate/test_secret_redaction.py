"""Regression tests for FortiGate secret redaction across sanitization, preview, and Excel exports."""

from __future__ import annotations

import io
import json
import re
import zipfile

from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.source_reporting import ExcelExportProfile
from fwmigrate.sanitization.config_anonymizer import SanitizeOptions, sanitize_config
from fwmigrate.vendors.fortigate.collection_source import FortiGateCollectedSourceSanitizer
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

_FAKE_ENC_BLOB_1 = "ENC " + ("A" * 44)
_FAKE_ENC_BLOB_2 = "ENC " + ("B" * 44)
_FAKE_ENC_BLOB_3 = "ENC " + ("C" * 44)

_SAMPLE_ADMIN_CONF = f"""#config-version=FGT60F-7.4.9-FW-build2829-250101:opmode=0:vdom=0:user=admin
config system admin
    edit "secadmin"
        set accprofile "super_admin"
        set vdom "root"
        set password {_FAKE_ENC_BLOB_1}
        set history0 {_FAKE_ENC_BLOB_1}
        set history1 {_FAKE_ENC_BLOB_2}
        set custom-opaque-secret-like {_FAKE_ENC_BLOB_3}
    next
end
"""


def test_fortigate_history_and_enc_blobs_redacted_everywhere():
    sanitized = sanitize_source("fortigate", _SAMPLE_ADMIN_CONF)
    assert not re.search(r"\bENC\s+[A-Za-z0-9+/=]{16,}", sanitized)

    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(sanitized)

    preview = reporter.build_preview(analysis, include_source_commands=False)
    preview_json = json.dumps(preview)
    assert not re.search(r"\bENC\s+[A-Za-z0-9+/=]{16,}", preview_json)

    for profile in (ExcelExportProfile.FAST, ExcelExportProfile.FULL):
        buf = io.BytesIO()
        reporter.export_excel(analysis, buf, profile=profile, source_name="synthetic.conf")
        with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zf:
            for member in zf.namelist():
                if member.endswith(".xml"):
                    xml_text = zf.read(member).decode("utf-8", errors="replace")
                    assert not re.search(r"\bENC\s+[A-Za-z0-9+/=]{16,}", xml_text), (
                        f"Unredacted ENC blob found in {profile.value} Excel member {member}"
                    )


def test_automation_payloads_are_redacted_from_all_source_surfaces():
    canaries = ("url-user-secret", "header-secret", "body-secret", "script-secret", "mail-secret", "aws-key-secret", "cloud-key-secret")
    source = '''config system automation-action
    edit webhook
        set action-type http
        set http-url "https://user:url-user-secret@example.invalid/hook?token=url-user-secret"
        set aws-api-key "aws-key-secret"
        set alicloud-access-key-secret "cloud-key-secret"
        config http-headers
            edit 1
                set key Authorization
                set value "Bearer header-secret"
            next
        end
        set http-body "first body-secret line
second body-secret line"
        set email-to "mail-secret@example.invalid"
        set script "line one script-secret
line two script-secret"
    next
end
'''
    for mode in ("secrets_only", "full_anonymize"):
        sanitized = sanitize_config(source, SanitizeOptions(mode=mode), vendor="fortigate")
        assert all(value not in sanitized.sanitized_text for value in canaries)

    collected = FortiGateCollectedSourceSanitizer().sanitize(source)
    assert all(value not in collected for value in canaries)

    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    preview_text = json.dumps(reporter.build_preview(analysis, include_source_commands=True))
    assert all(value not in preview_text for value in canaries)
    for profile in (ExcelExportProfile.FAST, ExcelExportProfile.FULL):
        buf = io.BytesIO()
        reporter.export_excel(analysis, buf, profile=profile, source_name="synthetic.conf")
        with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zf:
            workbook_text = "".join(zf.read(name).decode("utf-8", errors="replace") for name in zf.namelist() if name.endswith(".xml"))
        assert all(value not in workbook_text for value in canaries)
