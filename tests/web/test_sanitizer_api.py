import io

from fwmigrate.web import create_app
from tests.support.analysis import SAMPLE_FG_RAW, SAMPLE_PA_RAW


def test_sanitizer_api_raw_upload_modes():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    # Mode 1: secrets_only on raw FortiGate upload
    resp_m1 = client.post(
        "/api/source/sanitize",
        data={
            "file": (io.BytesIO(SAMPLE_FG_RAW.encode("utf-8")), "fg.conf"),
            "mode": "secrets_only",
        },
        content_type="multipart/form-data",
    )
    assert resp_m1.status_code == 200
    data_m1 = resp_m1.json
    assert data_m1["success"] is True
    assert data_m1["vendor"] == "fortigate"
    assert data_m1["mode"] == "secrets_only"
    assert data_m1["pre_redacted"] is False
    assert data_m1["parser_valid"] is True
    assert data_m1["output_filename"] == "fg_sanitized.conf"
    assert data_m1["counts"]["secrets"] >= 4
    assert data_m1["counts"]["certificates"] == 1
    assert "203.10.20.1 255.255.255.0" in data_m1["sanitized_text"]
    assert "SecretSnmpStr!" not in data_m1["sanitized_text"]

    # Mode 2: full_anonymize on raw Palo Alto XML upload
    resp_m2 = client.post(
        "/api/source/sanitize",
        data={
            "file": (io.BytesIO(SAMPLE_PA_RAW.encode("utf-8")), "pa.xml"),
            "mode": "full_anonymize",
            "shift_private_ips": "false",
            "mask_comments": "true",
            "custom_keywords": "AcmeCorp",
        },
        content_type="multipart/form-data",
    )
    assert resp_m2.status_code == 200
    data_m2 = resp_m2.json
    assert data_m2["success"] is True
    assert data_m2["vendor"] == "palo_alto"
    assert data_m2["mode"] == "full_anonymize"
    assert data_m2["output_filename"] == "pa_sanitized.xml"
    assert data_m2["parser_valid"] is True
    assert "198.51.100.10/29" in data_m2["sanitized_text"]
    assert "AcmeCorp" not in data_m2["sanitized_text"]
    assert "hostnames" in data_m2["mapping"]
    assert any(line.startswith("-") or line.startswith("+") for line in data_m2["diff_lines"])


def test_sanitizer_api_reuses_loaded_source_digest():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    preview_resp = client.post(
        "/api/preview",
        data={
            "source_vendor": "auto",
            "file": (io.BytesIO(SAMPLE_FG_RAW.encode("utf-8")), "fg.conf"),
        },
        content_type="multipart/form-data",
    )
    assert preview_resp.status_code == 200
    digest = preview_resp.json["source_digest"]

    # Mode 1 export from loaded digest (reusing pre-redacted source)
    m1_resp = client.post(
        "/api/source/sanitize",
        json={
            "source_vendor": "fortigate",
            "source_digest": digest,
            "source_name": "fg.conf",
            "mode": "secrets_only",
        },
    )
    assert m1_resp.status_code == 200
    assert m1_resp.json["pre_redacted"] is True
    assert m1_resp.json["parser_valid"] is True
    assert "SecretSnmpStr!" not in m1_resp.json["sanitized_text"]
    assert "MIIEowIBAAKCAQEAsecretkeydata12345" not in m1_resp.json["sanitized_text"]
    assert '<REDACTED>' in m1_resp.json["sanitized_text"]

    # Mode 2 export from loaded digest
    m2_resp = client.post(
        "/api/source/sanitize",
        json={
            "source_vendor": "fortigate",
            "source_digest": digest,
            "source_name": "fg.conf",
            "mode": "full_anonymize",
            "custom_keywords": "AcmeCorp",
        },
    )
    assert m2_resp.status_code == 200
    assert m2_resp.json["pre_redacted"] is True
    assert "198.51.100.1 255.255.255.0" in m2_resp.json["sanitized_text"]
    assert "AcmeCorp" not in m2_resp.json["sanitized_text"]


def test_sanitizer_api_rejects_bad_mode_and_unsafe_xml():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    bad_mode = client.post(
        "/api/source/sanitize",
        data={
            "file": (io.BytesIO(SAMPLE_FG_RAW.encode("utf-8")), "fg.conf"),
            "mode": "invalid_mode",
        },
        content_type="multipart/form-data",
    )
    assert bad_mode.status_code == 400

    bad_xml = client.post(
        "/api/source/sanitize",
        data={
            "file": (io.BytesIO(b'<?xml version="1.0"?><!DOCTYPE foo><config/>'), "pa.xml"),
            "mode": "secrets_only",
        },
        content_type="multipart/form-data",
    )
    assert bad_xml.status_code == 400


def test_sanitizer_identity_and_full_presets_over_http():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    for mode, shift, remaps in (("identifiers_only", "true", False), ("full_anonymize", "true", True)):
        response = client.post(
            "/api/source/sanitize",
            data={
                "file": (io.BytesIO(SAMPLE_FG_RAW.encode("utf-8")), "fg.conf"),
                "mode": mode,
                "shift_private_ips": shift,
                "mask_comments": "true",
                "custom_keywords": "AcmeCorp",
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 200
        data = response.json
        assert data["mode"] == mode and data["parser_valid"]
        assert "AcmeCorp" not in data["sanitized_text"]
        assert "Circuit ID 99123" not in data["sanitized_text"]
        assert ("203.10.20.1" not in data["sanitized_text"]) == remaps
        assert ("10.20.30.1" not in data["sanitized_text"]) == remaps
        assert (data["counts"]["private_ips"] > 0) == remaps
