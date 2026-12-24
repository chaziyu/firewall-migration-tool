"""HTTP API tests for Mode 5 FortiGate Portable CLI endpoint."""

from __future__ import annotations

import io
import json

from fwmigrate.web import create_app


SAMPLE_FG_CONF = """config firewall address
    edit "srv1"
        set subnet 10.10.1.10 255.255.255.255
    next
end
config firewall policy
    edit 1
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "srv1"
        set dstaddr "all"
        set service "ALL"
        set action accept
    next
end
config vpn ipsec phase1-interface
    edit "branch-vpn"
        set interface "wan1"
        set remote-gw 203.0.113.20
        set psksecret "TopSecretPsk123!"
    next
end
"""


def test_portable_cli_api_upload_and_interface_remap():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    resp = client.post(
        "/api/fortigate/portable-cli",
        data={
            "file": (io.BytesIO(SAMPLE_FG_CONF.encode("utf-8")), "edge.conf"),
            "categories": json.dumps(["objects", "vpn", "policies"]),
            "secret_mode": "comment_todo",
            "interface_map": json.dumps({"wan1": "port1", "internal": "port2"}),
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    data = resp.json
    assert data["success"] is True
    assert data["vendor"] == "fortigate"
    assert data["output_filename"] == "edge_portable.cli"
    assert [b["id"] for b in data["blocks"]] == ["objects", "vpn", "policies"]
    assert "TopSecretPsk123!" not in data["combined_cli"]
    assert '# [SET MANUALLY] set psksecret "<enter-secret>"' in data["combined_cli"]
    assert 'set srcintf "port2"' in data["combined_cli"]
    assert 'set dstintf "port1"' in data["combined_cli"]


def test_portable_cli_api_reuses_loaded_source_digest():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    preview_resp = client.post(
        "/api/preview",
        data={
            "source_vendor": "auto",
            "file": (io.BytesIO(SAMPLE_FG_CONF.encode("utf-8")), "hq.conf"),
        },
        content_type="multipart/form-data",
    )
    assert preview_resp.status_code == 200
    digest = preview_resp.json["source_digest"]

    resp = client.post(
        "/api/fortigate/portable-cli",
        json={
            "source_vendor": "fortigate",
            "source_digest": digest,
            "source_name": "hq.conf",
            "categories": ["objects", "vpn"],
            "secret_mode": "omit",
        },
    )
    assert resp.status_code == 200
    data = resp.json
    assert data["success"] is True
    assert data["filename"] == "hq.conf"
    assert "TopSecretPsk123!" not in data["combined_cli"]
    assert "psksecret" not in data["combined_cli"]
    assert len(data["skipped_secrets"]) == 1


def test_portable_cli_api_rejects_non_fortigate_input():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    resp = client.post(
        "/api/fortigate/portable-cli",
        data={"file": (io.BytesIO(b"<config></config>"), "pa.xml")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400
    assert resp.json["success"] is False
    assert "FortiGate" in resp.json["error"]


def test_portable_cli_api_keeps_parser_errors_as_bad_requests():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    resp = client.post(
        "/api/fortigate/portable-cli",
        data={
            "file": (io.BytesIO(b'config firewall address\n    edit "unterminated\n'), "broken.conf"),
        },
        content_type="multipart/form-data",
    )

    assert resp.status_code == 400
    assert resp.json["success"] is False
    assert resp.json["error"]
