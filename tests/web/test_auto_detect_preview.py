import io

from fwmigrate.web import create_app


FORTIGATE_SAMPLE = b"""config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
end
"""

PALO_SAMPLE = b'<config><shared><address><entry name="web"><ip-netmask>203.0.113.10</ip-netmask></entry></address></shared></config>'


def test_preview_auto_detects_fortigate_conf_and_cfg():
    client = create_app({"TESTING": True}).test_client()
    for ext in ("conf", "cfg"):
        response = client.post(
            "/api/preview",
            data={"source_vendor": "auto", "file": (io.BytesIO(FORTIGATE_SAMPLE), f"edge.{ext}")},
            content_type="multipart/form-data",
        )
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["success"] is True
        assert payload["vendor"] == "fortigate"
        assert payload["source_evidence"]["vendor"] == "fortigate"


def test_preview_auto_detects_palo_alto_xml_and_txt_xml():
    client = create_app({"TESTING": True}).test_client()
    for name in ("panorama.xml", "running-config.txt"):
        response = client.post(
            "/api/preview",
            data={"source_vendor": "auto", "file": (io.BytesIO(PALO_SAMPLE), name)},
            content_type="multipart/form-data",
        )
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["success"] is True
        assert payload["vendor"] == "palo_alto"
        assert payload["source_evidence"]["vendor"] == "palo_alto"


def test_preview_auto_detects_fortigate_txt():
    client = create_app({"TESTING": True}).test_client()
    response = client.post(
        "/api/preview",
        data={"source_vendor": "auto", "file": (io.BytesIO(FORTIGATE_SAMPLE), "fgt-backup.txt")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["success"] is True
    assert payload["vendor"] == "fortigate"


def test_preview_auto_rejects_unsupported_extension():
    client = create_app({"TESTING": True}).test_client()
    response = client.post(
        "/api/preview",
        data={"source_vendor": "auto", "file": (io.BytesIO(b"PK\x03\x04"), "techsupport.zip")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    payload = response.get_json()
    assert payload["success"] is False
    assert "auto-detect" in payload["error"].lower()


ASA_CLEAN_SAMPLE = b"""ASA Version 9.16(4)
hostname edge-asa
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 192.0.2.1 255.255.255.0
object network web-srv
 host 10.10.10.10
access-list outside_in extended permit tcp any object web-srv eq www
access-group outside_in in interface outside
"""

ASA_RAW_CAPTURE_SAMPLE = (
    b"edge-asa# show running-config\r\n"
    b"ASA Version 9.16(4)\r\n"
    b"hostname edge-asa\r\n"
    b"interface GigabitEthernet0/0\r\n"
    b" nameif outside\r\n"
    b"<--- More --->\r              \r security-level 0\r\n"
    b" ip address 192.0.2.1 255.255.255.0\r\n"
    b"object network web-srv\r\n"
    b"<--- More --->\r\n"
    b" host 10.10.10.10\r\n"
    b"access-list outside_in extended permit tcp any object web-srv eq www\r\n"
    b"access-group outside_in in interface outside\r\n"
    b"edge-asa# \r\n"
)

JUNOS_DISPLAY_SET_CLEAN = b"""set system host-name srx-edge
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24
set security address-book global address web-srv 10.10.10.10/32
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone trust
set security policies from-zone untrust to-zone trust policy allow-web match source-address any
set security policies from-zone untrust to-zone trust policy allow-web match destination-address web-srv
set security policies from-zone untrust to-zone trust policy allow-web match application junos-http
set security policies from-zone untrust to-zone trust policy allow-web then permit
"""

JUNOS_DISPLAY_SET_RAW_CAPTURE = (
    b"{primary:node0}\r\n"
    b"admin@srx-edge> show configuration | display set\r\n"
    b"set system host-name srx-edge\r\n"
    b"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\r\n"
    b"---(more)---\r\n"
    b"set security address-book global address web-srv 10.10.10.10/32\r\n"
    b"set security zones security-zone untrust interfaces ge-0/0/0.0\r\n"
    b"set security zones security-zone trust\r\n"
    b"set security policies from-zone untrust to-zone trust policy allow-web match source-address any\r\n"
    b"set security policies from-zone untrust to-zone trust policy allow-web match destination-address web-srv\r\n"
    b"set security policies from-zone untrust to-zone trust policy allow-web match application junos-http\r\n"
    b"set security policies from-zone untrust to-zone trust policy allow-web then permit\r\n"
    b"\r\n"
    b"{primary:node0}\r\n"
    b"admin@srx-edge> \r\n"
)

JUNOS_HIERARCHICAL_CLEAN = b"""version 21.4R3;
system {
    host-name srx-edge;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 192.0.2.1/24;
            }
        }
    }
}
security {
    address-book {
        global {
            address web-srv 10.10.10.10/32;
        }
    }
    zones {
        security-zone untrust {
            interfaces {
                ge-0/0/0.0;
            }
        }
        security-zone trust;
    }
    policies {
        from-zone untrust to-zone trust {
            policy allow-web {
                match {
                    source-address any;
                    destination-address web-srv;
                    application junos-http;
                }
                then {
                    permit;
                }
            }
        }
    }
}
"""

JUNOS_HIERARCHICAL_RAW_CAPTURE = (
    b"{primary:node0}\r\n"
    b"admin@srx-edge> show configuration\r\n"
    + JUNOS_HIERARCHICAL_CLEAN.replace(b"\n", b"\r\n", 4)
    .replace(b"interfaces {", b"---(more 50%)---\r\ninterfaces {")
    + b"\r\n{primary:node0}\r\nadmin@srx-edge> \r\n"
)


def _assert_preview_and_excel(client, sample: bytes, filename: str, expected_vendor: str):
    response = client.post(
        "/api/preview",
        data={"source_vendor": "auto", "file": (io.BytesIO(sample), filename)},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200, response.get_json()
    payload = response.get_json()
    assert payload["success"] is True
    assert payload["vendor"] == expected_vendor
    assert payload["source_evidence"]["vendor"] == expected_vendor

    excel_response = client.post(
        "/api/extract/excel",
        json={"source_vendor": expected_vendor, "source_digest": payload["source_digest"]},
    )
    assert excel_response.status_code == 200
    assert len(excel_response.data) > 0
    return payload


def test_preview_auto_detects_cisco_asa_clean_and_raw_captures():
    client = create_app({"TESTING": True}).test_client()
    for filename, sample in (
        ("asa-show-run.txt", ASA_CLEAN_SAMPLE),
        ("asa-clean.cfg", ASA_CLEAN_SAMPLE),
        ("asa-ssh-capture.txt", ASA_RAW_CAPTURE_SAMPLE),
    ):
        payload = _assert_preview_and_excel(client, sample, filename, "cisco_asa")
        interfaces = payload["sections"]["interfaces"]
        addresses = payload["sections"]["addresses"]
        policies = payload["sections"]["policies"]
        assert any(item.get("display_name") == "outside" and item.get("ip") == ["192.0.2.1"] for item in interfaces)
        assert any(item.get("name") == "web-srv" for item in addresses)
        assert any(item.get("acl_name") == "outside_in" for item in policies)
        if filename == "asa-ssh-capture.txt":
            raw_text = payload["source_evidence"]["source_text"]
            assert "<--- More --->" not in raw_text
            assert "edge-asa#" not in raw_text


def test_preview_auto_detects_juniper_srx_display_set_and_hierarchical_captures():
    client = create_app({"TESTING": True}).test_client()
    for filename, sample in (
        ("srx.set", JUNOS_DISPLAY_SET_CLEAN),
        ("srx-set.txt", JUNOS_DISPLAY_SET_CLEAN),
        ("srx-set-capture.txt", JUNOS_DISPLAY_SET_RAW_CAPTURE),
        ("srx-hier.conf", JUNOS_HIERARCHICAL_CLEAN),
        ("srx-hier-capture.txt", JUNOS_HIERARCHICAL_RAW_CAPTURE),
    ):
        payload = _assert_preview_and_excel(client, sample, filename, "juniper_srx")
        assert any(item.get("name") == "ge-0/0/0.0" for item in payload["sections"]["interfaces"])
        assert any(item.get("name") == "web-srv" for item in payload["sections"]["addresses"])
        assert any(item.get("name") == "allow-web" for item in payload["sections"]["policies"])


def test_preview_still_rejects_relative_junos_display_set_capture():
    client = create_app({"TESTING": True}).test_client()
    relative_capture = (
        b"{primary:node0}\n"
        b"[edit interfaces ge-0/0/0]\n"
        b"admin@srx-edge# show | display set\n"
        b"set unit 0 family inet address 192.0.2.1/24\n"
    )
    response = client.post(
        "/api/preview",
        data={"source_vendor": "auto", "file": (io.BytesIO(relative_capture), "srx-relative.set")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    assert response.get_json()["success"] is False
