"""Real web workflows; detailed processing correctness belongs to backend suites."""

from __future__ import annotations

from docx import Document
from fwmigrate.analysis.maintenance import catalog_snapshot
from fwmigrate.analysis.maintenance import lifecycle as lifecycle_eval
from fwmigrate.analysis.maintenance.cve_reference import CVE_MONITOR_MANIFEST_URL
from fwmigrate.analysis.maintenance.cve_reference import build_release_index_url
from fwmigrate.collection import CollectedSource
from fwmigrate.collection import CollectionPart
from fwmigrate.collection import CollectionStatus
from fwmigrate.collection import source_collectors
from fwmigrate.infrastructure.cache.cve_cache import clear_cve_cache
from fwmigrate.infrastructure.cache.cve_cache import configure_persistent_cve_cache
from fwmigrate.web import create_app
from fwmigrate.web_support import chat_providers
from fwmigrate.web_support import chat_service
from openpyxl import load_workbook
from pathlib import Path
from tests.conversion.checkpoint_to_fortigate.test_conversion import _cp_bundle
from tests.support.analysis import FG_PM_PASS_CONF
from tests.support.analysis import FG_WHERE_USED_SAMPLE
from tests.support.analysis import PA_PM_PASS_XML
from tests.support.analysis import PA_WHERE_USED_SAMPLE
from tests.support.analysis import SAMPLE_FG_RAW
from tests.support.analysis import SAMPLE_PA_RAW
from tests.support.analysis import SAMPLE_TSF_LOG as SAMPLE_LOG
from tests.support.analysis import SAMPLE_TSF_TECHSUPPORT as SAMPLE_TECHSUPPORT
from tests.support.analysis import make_zip_bytes
from tests.support.web import complete_checkpoint_scope
from tests.web.source_reporting_fixtures import ALL_VENDOR_SOURCE_CASES
import base64
import io
import json
import pytest
import re
import tarfile
import time
import zipfile
import zlib


FORTIGATE_SAMPLE = b"""config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
end
"""


PALO_SAMPLE = b'<config><shared><address><entry name="web"><ip-netmask>203.0.113.10</ip-netmask></entry></address></shared></config>'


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


FIXTURES = Path(__file__).parents[1] / "fixtures"


SAMPLE_ASA = """\
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 192.0.2.1 255.255.255.0
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.10.1 255.255.255.0
!
object network WEB_SRV
 host 10.10.10.20
!
access-list OUTSIDE_IN extended permit tcp any object WEB_SRV eq 443
access-group OUTSIDE_IN in interface outside
"""


@pytest.fixture
def client():
    return create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()


INITIAL = b"# Generated by /bin/confd\nmachine:hostname synthetic\npasswd:admin:passwd synthetic-secret\n"


def _archive(members):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        for name, value in members:
            item = tarfile.TarInfo(name)
            item.size = len(value)
            archive.addfile(item, io.BytesIO(value))
    raw.seek(0)
    return raw


def _make_tsf_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def running(address="192.0.2.1", rule="allow", extra=""):
    return f"""<config><devices><entry name="localhost.localdomain">
      <vsys><entry name="vsys1"><address>
        <entry name="server"><ip-netmask>{address}</ip-netmask><future-password>synthetic-secret</future-password></entry>
        {extra}</address><rulebase><security><rules><entry name="{rule}">
        <from><member>trust</member></from><to><member>untrust</member></to>
        <source><member>any</member></source><destination><member>server</member></destination>
        <action>allow</action></entry></rules></security></rulebase></entry></vsys>
      </entry></devices></config>""".encode()


def upload(client, files):
    data = make_zip_bytes(files)
    response = client.post("/api/tsf/upload", data={"file": (io.BytesIO(data), "synthetic.zip")})
    return wait_session(client, response)


def wait_session(client, response, **options):
    assert response.status_code == 202, response.json
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        progress = client.get(f"/api/tsf/progress/{response.json['job_id']}", **options).json
        if progress["status"] == "done":
            return progress["session_id"]
        assert progress["status"] != "error", progress
        time.sleep(0.02)
    raise AssertionError("Indexing timed out")


def pdf_streams(data):
    decoded = []
    for raw in re.findall(rb"stream\r?\n(.*?)endstream", data, re.S):
        try:
            if raw.endswith(b"~>"):
                raw = base64.a85decode(raw, adobe=True)
            decoded.append(zlib.decompress(raw))
        except (ValueError, zlib.error):
            decoded.append(raw)
    return b"\n".join(decoded)


_FG_CONF = """#config-version=FGT60F-7.4.9-FW-build2829-250101:opmode=0:vdom=0:user=admin
config system interface
    edit "internal"
        set vdom "root"
        set ip 10.10.0.1 255.255.255.0
    next
    edit "wan1"
        set vdom "root"
        set ip 198.51.100.2 255.255.255.248
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 198.51.100.1
        set device "wan1"
    next
end
config firewall policy
    edit 1
        set name "Allow_HTTPS"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
        set nat enable
    next
end
"""


_FG_CONF_2 = _FG_CONF.replace('set name "Allow_HTTPS"', 'set name "Allow_HTTPS_V2"')


_PA_XML = """<config version="11.1.0">
  <devices><entry name="fw">
    <network>
      <interface><ethernet>
        <entry name="ethernet1/1"><link-state>up</link-state><layer3><ip><entry name="198.51.100.2/29"/></ip></layer3></entry>
        <entry name="ethernet1/2"><link-state>up</link-state><layer3><ip><entry name="10.10.0.1/24"/></ip></layer3></entry>
      </ethernet></interface>
      <virtual-router><entry name="default">
        <interface><member>ethernet1/1</member><member>ethernet1/2</member></interface>
        <routing-table><ip><static-route>
          <entry name="def"><destination>0.0.0.0/0</destination><interface>ethernet1/1</interface><nexthop><ip-address>198.51.100.1</ip-address></nexthop></entry>
        </static-route></ip></routing-table>
      </entry></virtual-router>
    </network>
    <vsys><entry name="vsys1">
      <zone>
        <entry name="untrust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
        <entry name="trust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
      </zone>
      <rulebase><security><rules>
        <entry name="Allow_HTTPS">
          <from><member>trust</member></from><to><member>untrust</member></to>
          <source><member>any</member></source><destination><member>any</member></destination>
          <service><member>service-https</member></service><action>allow</action>
        </entry>
      </rules></security></rulebase>
    </entry></vsys>
  </entry></devices>
</config>"""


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


_FG_SSL_CONF = """#config-version=FGT60F-7.4.9-FW-build2829-250101:opmode=0:vdom=0:user=admin
config vpn ssl web portal
    edit "full-access"
        set tunnel-mode enable
        set ip-pools "SSLVPN_ADDR"
    next
end
config vpn ssl settings
    set servercert "Fortinet_Factory"
    set source-interface "wan1"
    set tunnel-ip-pools "SSLVPN_ADDR"
    set dns-server1 10.10.0.53
end
config firewall policy
    edit 5
        set name "SSL_Access"
        set srcintf "ssl.root"
        set dstintf "internal"
        set action accept
        set srcaddr "SSLVPN_ADDR"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
    next
end
"""


_SSL_PA_XML = """<config version="11.1.0">
  <devices><entry name="fw"><vsys><entry name="vsys1"/></vsys></entry></devices>
</config>"""


SOURCE = "hostname asa\nusername admin password 0 do-not-save\ninterface GigabitEthernet0/1\n nameif outside\n ip address 203.0.113.1 255.255.255.0\n"


def _payload(password="do-not-persist"):
    return {"vendor": "cisco_asa", "connection": {
        "host": "192.0.2.1", "port": 22, "username": "admin", "password": password,
    }}


@pytest.fixture
def _reset_lifecycle_cache(monkeypatch):
    monkeypatch.delenv("DISABLE_ONLINE_CHECKS", raising=False)
    monkeypatch.delenv("FWMIGRATE_DISABLE_ONLINE_CHECKS", raising=False)
    monkeypatch.setattr(catalog_snapshot, "_fetch", lambda *args: (_ for _ in ()).throw(OSError("Network disabled")))
    lifecycle_eval.clear_lifecycle_cache()
    yield
    lifecycle_eval.clear_lifecycle_cache()


RELEASE_A = "a" * 64


def _manifest(release: str = RELEASE_A, *, schema: int = 1, index_bytes: int = 2048) -> bytes:
    return json.dumps({
        "schemaVersion": schema,
        "release": release,
        "generatedAt": "2026-12-23T11:24:49Z",
        "indexBytes": index_bytes,
        "cveCount": 3,
    }).encode("utf-8")


def _index(release: str = RELEASE_A, records: list[dict] | None = None, *, schema: int = 2) -> bytes:
    return json.dumps({
        "schemaVersion": schema,
        "release": release,
        "generatedAt": "2026-12-23T11:24:49Z",
        "coverageStart": "2026-08-25T00:00:00Z",
        "records": records if records is not None else [
            {
                "id": "CVE-2026-10002",
                "vendorId": "palo-alto",
                "title": "PAN-OS second issue",
                "cvePublished": "2026-12-20T10:00:00Z",
                "cvss": None,
                "listing": {"product": {"label": "PAN-OS"}},
                "references": ["javascript:alert(1)", "http://insecure.example.com"],
            },
            {
                "id": "CVE-2026-10001",
                "vendorId": "palo-alto",
                "title": "PAN-OS critical issue",
                "cvePublished": "2026-12-20T10:00:00Z",
                "cvss": 9.8,
                "listing": {"product": {"label": "PAN-OS"}, "advisory": "PAN-SA-2026-0001"},
                "references": ["https://security.paloaltonetworks.com/CVE-2026-10001"],
            },
            {
                "id": "CVE-2026-10003",
                "vendorId": "fortinet",
                "title": "FortiOS issue",
                "cvePublished": "2026-12-10T00:00:00Z",
                "change": {"kind": "updated", "at": "2026-12-22T09:00:00Z"},
                "cvss": 7.5,
                "listing": {"product": {"label": "FortiOS 7.4"}},
                "references": [],
            },
        ],
    }).encode("utf-8")


@pytest.fixture
def _reset_cve_cache():
    clear_cve_cache()
    configure_persistent_cve_cache(None)
    yield
    clear_cve_cache()
    configure_persistent_cve_cache(None)


@pytest.mark.parametrize(("vendor", "filename", "source"), ALL_VENDOR_SOURCE_CASES)
def test_api_preview_contract_for_every_vendor(vendor, filename, source):
    required_sections = {"interfaces", "addresses", "address_groups", "services", "service_groups",
                         "schedules", "policies", "nat", "routes", "vpn_tunnels", "vpn_phase2",
                         "validation", "unresolved_references"}
    client = create_app({"TESTING": True}).test_client()
    response = client.post(
        "/api/preview",
        data={"source_vendor": vendor, "file": (io.BytesIO(source.encode()), filename)},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200, response.get_json()
    report = response.get_json()
    assert report["vendor"] == vendor
    assert isinstance(report["summary"]["objects"], dict)
    assert isinstance(report["summary"]["validation"], dict)
    assert required_sections <= set(report["sections"])
    assert all(isinstance(report["sections"][name], list) for name in required_sections)
    json.dumps(report)

    exported = client.post('/api/extract/excel', data={
        'source_vendor': vendor, 'file': (io.BytesIO(source.encode()), filename),
    })
    assert exported.status_code == 200, (vendor, exported.get_json())
    workbook = load_workbook(io.BytesIO(exported.data), read_only=True)
    try:
        assert 'Summary' in workbook.sheetnames and len(workbook.sheetnames) > 1
    finally:
        workbook.close()
        exported.close()


@pytest.mark.parametrize(("vendor", "fixture"), [
    ("fortigate", "example_fortigate.conf"),
    ("palo_alto", "example_palo_alto.xml"),
])
def test_progressive_preview_matches_full_and_restores_expired_source(vendor, fixture):
    source = (Path(__file__).resolve().parents[1] / "fixtures" / fixture).read_bytes()
    client = create_app({"TESTING": True}).test_client()

    def preview(**options):
        response = client.post("/api/preview", data={
            "source_vendor": vendor, "file": (io.BytesIO(source), fixture), **options,
        })
        assert response.status_code == 200
        return response.get_json()

    initial = preview(defer_details="true")
    deferred = initial["deferred_sections"]
    assert deferred
    section = next(iter(deferred))
    payload = {"source_vendor": vendor, "source_digest": initial["source_digest"], "section": section}
    response = client.post("/api/preview/section", json=payload)
    assert response.status_code == 200
    assert isinstance(response.get_json()["rows"], list)
    restored = create_app({"TESTING": True}).test_client()
    assert restored.post("/api/preview/section", json=payload).status_code == 410
    payload.pop("source_digest")
    response = restored.post("/api/preview/section", json={**payload, "source": initial["source_evidence"]})
    assert response.status_code == 200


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


@pytest.mark.parametrize(
    "pair,source_fn,options",
    [
        (
            "fortigate_to_palo_alto",
            lambda: {
                "vendor": "fortigate",
                "source_text": (FIXTURES / "fortigate" / "palo_alto_mvp.conf").read_text(encoding="utf-8"),
                "source_name": "palo_alto_mvp.conf",
            },
            {
                json.dumps(["root", "vdom", "root", "vsys"], separators=(",", ":")): "vsys1",
                json.dumps(["root", "vdom", "root", "virtual_router"], separators=(",", ":")): "default",
                json.dumps(["root", "interface", "lan", "target_interface"], separators=(",", ":")): "ethernet1/1",
                json.dumps(["root", "interface", "lan", "target_zone"], separators=(",", ":")): "trust",
                json.dumps(["root", "interface", "wan", "target_interface"], separators=(",", ":")): "ethernet1/2",
                json.dumps(["root", "interface", "wan", "target_zone"], separators=(",", ":")): "untrust",
            },
        ),
        (
            "palo_alto_to_fortigate",
            lambda: {
                "vendor": "palo_alto",
                "source_text": (FIXTURES / "palo_alto" / "fortigate_conversion.xml").read_text(encoding="utf-8"),
                "source_name": "fortigate_conversion.xml",
            },
            {},
        ),
        (
            "cisco_asa_to_fortigate",
            lambda: {"vendor": "cisco_asa", "source_text": SAMPLE_ASA, "source_name": "asa.cfg"},
            {"interface_mapping": {"inside": "port1", "outside": "port2"}},
        ),
        (
            "cisco_asa_to_palo_alto",
            lambda: {"vendor": "cisco_asa", "source_text": SAMPLE_ASA, "source_name": "asa.cfg"},
            {
                "interface_mapping": {"inside": "ethernet1/1", "outside": "ethernet1/2"},
                "zone_mapping": {"inside": "trust", "outside": "untrust"},
            },
        ),
        (
            "checkpoint_to_fortigate",
            lambda: {"vendor": "checkpoint", "source_text": json.dumps(complete_checkpoint_scope(_cp_bundle())), "source_name": "cp.json"},
            {
                "policy_package": "Standard",
                "access_layer": "Network",
                "target_vdom": "root",
                "interface_mapping": {"eth0": "port1", "eth1": "port2"},
                "zone_mapping": {"eth0": "trust", "eth1": "untrust"},
            },
        ),
        (
            "checkpoint_to_palo_alto",
            lambda: {"vendor": "checkpoint", "source_text": json.dumps(complete_checkpoint_scope(_cp_bundle())), "source_name": "cp.json"},
            {
                "policy_package": "Standard",
                "access_layer": "Network",
                "target_vsys": "vsys1",
                "interface_mapping": {"eth0": "ethernet1/1", "eth1": "ethernet1/2"},
                "zone_mapping": {"eth0": "trust", "eth1": "untrust"},
            },
        ),
    ],
)
def test_unified_conversion_lifecycle_across_all_six_pairs(client, pair, source_fn, options):
    src = source_fn()
    r_start = client.post(
        "/api/conversion",
        json={"source": src, "pair": pair, "scope": "full", "options": options},
    )
    assert r_start.status_code == 201, r_start.get_data(as_text=True)
    data = r_start.get_json()
    cid = data["conversion_id"]
    rev = data["revision"]
    assert rev == 1
    assert data["output"]["offline_candidate"] is True
    assert data["output"]["destination_verified"] is False
    assert data["output"]["command_count"] > 0
    assert "preview_lines" not in data["output"]
    assert "selected_keys" not in data
    assert all("selectable" not in item for item in data["items"])

    result = client.get(f"/api/conversion/{cid}/result")
    assert result.status_code == 200 and result.get_json()["revision"] == rev
    commands = client.get(f"/api/conversion/{cid}/cli?revision={rev}")
    assert commands.status_code == 200 and commands.get_json()["commands"]
    exported = client.get(f"/api/conversion/{cid}/export?revision={rev}&format=commands")
    assert exported.status_code == 200 and exported.data
    bundle = client.get(f"/api/conversion/{cid}/export?revision={rev}&format=bundle")
    assert bundle.status_code == 200
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        assert data["output"]["filename"] in archive.namelist()
        assert "conversion_report.json" in archive.namelist()
        assert archive.testzip() is None
    assert client.application.test_client().get(f"/api/conversion/{cid}/cli?revision={rev}").status_code == 404
    assert client.patch(f"/api/conversion/{cid}", json={"revision": rev + 99, "scope": "objects"}).status_code == 409
    updated = client.patch(f"/api/conversion/{cid}", json={"revision": rev, "scope": "objects"})
    assert updated.status_code == 200 and updated.get_json()["revision"] == rev + 1
    assert client.delete(f"/api/conversion/{cid}").status_code == 200
    assert client.get(f"/api/conversion/{cid}/result").status_code == 404


def test_conversion_rejects_missing_or_invalid_source(client):
    r = client.post("/api/conversion", json={"pair": "fortigate_to_palo_alto", "scope": "full"})
    assert r.status_code == 400
    assert r.get_json()["success"] is False


def test_pairs_discovery_and_retired_routes_return_404(client):
    resp = client.get("/api/conversion/pairs")
    assert resp.status_code == 200
    pairs = resp.get_json()["pairs"]
    pair_ids = [p["pair_id"] for p in pairs]
    assert pair_ids == sorted(pair_ids)
    assert set(pair_ids) == {
        "fortigate_to_palo_alto",
        "palo_alto_to_fortigate",
        "cisco_asa_to_fortigate",
        "cisco_asa_to_palo_alto",
        "checkpoint_to_fortigate",
        "checkpoint_to_palo_alto",
    }
    for retired in (
        "/api/migration/design/prepare",
        "/api/migration/design/generate",
        "/api/migration/cisco_asa_to_fortigate/design/prepare",
        "/api/migration/cisco_asa_to_palo_alto/design/prepare",
        "/api/migration/checkpoint_to_fortigate/design/prepare",
        "/api/migration/checkpoint_to_palo_alto/design/prepare",
        "/api/migration/pairs",
    ):
        assert client.post(retired, json={}).status_code == 404
        assert client.get(retired).status_code == 404


def test_fmc_backup_select_preview_export_and_session_isolation(tmp_path):
    import gzip
    import io
    import json
    import sqlite3
    import tarfile

    def tar(entries):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            for name, data in entries:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        return buffer.getvalue()

    database = tmp_path / "deployment.db"
    with sqlite3.connect(database) as connection:
        for table in ("objects", "policies"):
            connection.execute(f"CREATE TABLE {table}(uuid TEXT, name TEXT, type TEXT, data TEXT)")
        uid = "11111111-1111-4111-8111-111111111111"
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            uid, "test-object", "NetworkObject",
            json.dumps({"uuid": uid, "name": "test-object", "isGroup": "false", "ip": ["192.0.2.1"]}),
        ))
        rule_id = "22222222-2222-4222-8222-222222222222"
        policy_id = "33333333-3333-4333-8333-333333333333"
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            rule_id, "test-rule", "FirewallRule",
            json.dumps({"uuid": rule_id, "id": 7, "name": "test-rule", "action": "ALLOW",
                        "disabled": "false", "sourceNetworks": {"objects": [uid, "44444444-4444-4444-8444-444444444444"], "literals": []}}),
        ))
        connection.execute("INSERT INTO policies VALUES (?, ?, ?, ?)", (
            policy_id, "test-policy", "FirewallPolicy",
            json.dumps({"uuid": policy_id, "name": "test-policy", "ruleSets": [{"name": "Rules", "rules": [rule_id]}]}),
        ))
        url_id = "55555555-5555-4555-8555-555555555555"
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            url_id, "large-url", "URLObject",
            json.dumps({"uuid": url_id, "name": "large-url", "isGroup": False,
                        "url": [f"host{i}.example.test/path/to/resource" for i in range(1200)]}),
        ))
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            "66666666-6666-4666-8666-666666666666", "unassigned", "FirewallRule",
            json.dumps({"uuid": "66666666-6666-4666-8666-666666666666",
                        "name": "unassigned", "action": "ALLOW", "urls": {"objects": [url_id]}}),
        ))
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            "unsupported", "unsupported", "SensitiveUnknownType",
            json.dumps({"password": "synthetic-secret-marker"}),
        ))
    prefix = "var/opt/CSCOpx/files/vms/archive/devfiles/1/PRIMARY/RUNNING/2/"
    package = gzip.compress(tar([("deployment.db", database.read_bytes())]))
    inner = gzip.compress(tar([
        (prefix + "assoc/policy_deployment.tgz", package),
        (prefix + "config", b"hostname test-fw\ninterface GigabitEthernet0/0\n nameif inside\n"
         b"access-list example advanced permit ip any any rule-id 7\n"
         b"access-group example global\naccess-list example extended permit ip any any\n"
         b"policy-map GLOBAL\n class DEFAULT\n  inspect sip\n"
         b"class-map DEFAULT\n match default-inspection-traffic\nservice-policy GLOBAL global\n"),
    ]))
    raw = tar([("var/tmp/backupSynthetic/0/vms/filebackup.tar.gz", inner)])
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    other = app.test_client()
    try:
        result = client.post("/api/fmc-backup/upload", data=raw, content_type="application/octet-stream")
        assert result.status_code == 200
        first = client.post("/api/fmc-backup/upload", data=raw[:128], content_type="application/octet-stream",
                            headers={"X-FMC-Total": str(len(raw)), "X-FMC-Offset": "0"}).get_json()
        assert first["next_offset"] == 128 and "backup_id" not in first
        headers = {"X-FMC-Total": str(len(raw)), "X-FMC-Offset": "128", "X-FMC-Upload": first["upload_id"]}
        def finish(session, values):
            return session.post("/api/fmc-backup/upload", data=raw[128:],
                                content_type="application/octet-stream", headers=values)
        assert finish(other, headers).status_code == 400
        assert finish(client, {**headers, "X-FMC-Offset": "127"}).status_code == 400
        result = finish(client, headers)
        assert result.status_code == 200 and finish(client, headers).status_code == 400
        catalog = result.get_json()
        token = catalog["backup_id"]
        selection = {"backup_id": token, "archive_id": "1", "revision": "2", "cli_member": prefix + "config"}
        assert other.post("/api/fmc-backup/select", json=selection).status_code == 400
        response = client.post("/api/fmc-backup/select", json=selection)
        assert response.status_code == 200
        preview = response.get_json()
        revision_token = preview["source_evidence"]["backup_revision_token"]
        search_request = {"source_vendor": "cisco_ftd", "source": preview["source_evidence"], "query": "192.0.2.1"}
        search = client.post("/api/source/where-used", json=search_request)
        assert search.status_code == 200 and search.get_json()["categories"]
        assert other.post("/api/source/where-used", json=search_request).status_code == 400
        request = {"backup_id": token, "backup_revision_token": revision_token}
        for endpoint in ("overview", "audit"):
            result = client.post(f"/api/fmc-backup/{endpoint}", json=request)
            assert result.status_code == 200 and result.get_json()["vendor"] == "cisco_ftd"
            assert other.post(f"/api/fmc-backup/{endpoint}", json=request).status_code == 400
        section = {**request, "section": "policies"}
        result = client.post("/api/fmc-backup/section", json=section)
        assert result.status_code == 200 and result.get_json()["rows"]
        assert other.post("/api/fmc-backup/section", json=section).status_code == 400
        workbook = client.post("/api/fmc-backup/excel", json={**request, "excel_profile": "fast"})
        assert workbook.status_code == 200
        book = load_workbook(io.BytesIO(workbook.data), read_only=True)
        try:
            assert book.sheetnames
        finally:
            book.close()
            workbook.close()
        assert client.delete(f"/api/fmc-backup/{token}").status_code == 200
        assert client.post("/api/fmc-backup/section", json=section).status_code == 400
    finally:
        app.extensions["fmc_backup_workspace"].clear()


def test_tgz_upload_endpoint_reads_bounded_request_stream(local_client):
    archive = _archive([("config/db/initial", INITIAL)]).getvalue()
    response = local_client.post("/api/checkpoint-backup/upload", data=archive, content_type="application/octet-stream")
    assert response.status_code == 200, response.get_json()
    assert response.get_json()["success"] is True
    timing = response.headers["Server-Timing"]
    assert all(f"{stage};dur=" in timing for stage in ("archive", "snapshot", "analysis", "preview", "total"))


def test_tsf_api_end_to_end_lifecycle(tmp_path: Path):
    app = create_app({
        "TESTING": True,
        "WEB_MODE": "local",
        "TSF_SESSIONS_DIR": str(tmp_path),
    })
    client = app.test_client()

    lines = "\n".join(
        f"line {i}: tunnel 192.0.2.10 down" if i == 510 else f"line {i}: ok"
        for i in range(1, 520)
    )
    zip_bytes = _make_tsf_zip({
        "var/log/pan/mp-log.log": lines.encode("utf-8"),
        "opt/pancfg/running-config.xml": b"<config><hostname>PA-VM</hostname></config>",
        "var/log/raw.png": b"\x89PNG\r\n\x1a\n",
    })

    upload_resp = client.post(
        "/api/tsf/upload",
        data={"file": (io.BytesIO(zip_bytes), "techsupport.zip")},
        content_type="multipart/form-data",
    )
    assert upload_resp.status_code == 202
    job_id = upload_resp.json["job_id"]

    session_id = ""
    deadline = time.time() + 5.0
    while time.time() < deadline:
        prog = client.get(f"/api/tsf/progress/{job_id}").json
        if prog["status"] == "done":
            session_id = prog["session_id"]
            assert prog["total_files"] == 3
            break
        assert prog["status"] != "error", prog
        time.sleep(0.02)
    assert session_id

    # Wait for content index completion
    deadline = time.time() + 5.0
    while time.time() < deadline:
        status = client.get(f"/api/tsf/status?session_id={session_id}").json
        if status["content_ready"]:
            break
        time.sleep(0.02)
    assert status["content_ready"] is True
    assert status["total_files"] == 3

    tree = client.get(f"/api/tsf/tree?session_id={session_id}&path=").json
    assert tree["dirs"] == ["opt", "var"]

    fn_search = client.get(f"/api/tsf/search?session_id={session_id}&mode=filename&q=running-config").json
    assert fn_search["results"][0]["rel_path"] == "opt/pancfg/running-config.xml"

    content_search = client.get(f"/api/tsf/search?session_id={session_id}&mode=content&q=192.0.2.10").json
    assert len(content_search["results"]) == 1
    assert content_search["results"][0]["line_number"] == 510

    file_view = client.get(
        f"/api/tsf/file?session_id={session_id}&path=var/log/pan/mp-log.log&jump_line=510"
    ).json
    assert file_view["success"] is True
    assert file_view["page"] == 1
    assert file_view["total_pages"] == 2
    assert any(ln == 510 for ln, _ in file_view["lines"])

    bin_view = client.get(f"/api/tsf/file?session_id={session_id}&path=var/log/raw.png").json
    assert bin_view["success"] is False
    assert bin_view["is_binary"] is True

    dl = client.get(f"/api/tsf/download?session_id={session_id}&path=opt/pancfg/running-config.xml")
    assert dl.status_code == 200
    assert b"<hostname>PA-VM</hostname>" in dl.data
    dl.close()

    deleted = client.delete(f"/api/tsf/session/{session_id}")
    assert deleted.status_code == 200
    assert client.get(f"/api/tsf/status?session_id={session_id}").status_code == 404


def test_tsf_upload_validation_and_invalid_session(tmp_path: Path):
    client = create_app({
        "TESTING": True,
        "WEB_MODE": "local",
        "TSF_SESSIONS_DIR": str(tmp_path),
    }).test_client()

    non_zip = client.post(
        "/api/tsf/upload",
        data={"file": (io.BytesIO(b"hello"), "config.xml")},
        content_type="multipart/form-data",
    )
    assert non_zip.status_code == 400

    assert client.get("/api/tsf/status?session_id=../bad").status_code == 400
    assert client.get("/api/tsf/progress/invalid").status_code == 400
    assert client.get("/api/tsf/progress/" + ("0" * 32)).status_code == 404


def test_tsf_api_accepts_tgz_archive(tmp_path: Path):
    import tarfile

    app = create_app({
        "TESTING": True,
        "WEB_MODE": "local",
        "TSF_SESSIONS_DIR": str(tmp_path),
    })
    client = app.test_client()

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in (
            ("./opt/pancfg/running-config.xml", b"<config><hostname>PA-TGZ</hostname></config>"),
            ("./var/log/pan/mp-log.log", b"line1\nline2: tgz tunnel ok\n"),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

    up = client.post(
        "/api/tsf/upload",
        data={"file": (io.BytesIO(buf.getvalue()), "techsupport.tgz")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 202
    job_id = up.json["job_id"]

    deadline = time.time() + 10.0
    prog = {}
    while time.time() < deadline:
        prog = client.get(f"/api/tsf/progress/{job_id}").json
        if prog["status"] in ("done", "error"):
            break
        time.sleep(0.05)

    assert prog["status"] == "done", prog
    session_id = prog["session_id"]

    tree = client.get(f"/api/tsf/tree?session_id={session_id}&path=").json
    assert tree["success"] is True
    assert tree["dirs"] == ["opt", "var"]

    file_view = client.get(
        f"/api/tsf/file?session_id={session_id}&path=var/log/pan/mp-log.log"
    ).json
    assert file_view["success"] is True
    assert any("tgz tunnel ok" in text for _, text in file_view["lines"])

    deleted = client.delete(f"/api/tsf/session/{session_id}")
    assert deleted.status_code == 200


def test_tsf_extended_api_endpoints(tmp_path: Path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    client = app.test_client()

    zip_bytes = make_zip_bytes({
        "techsupport.txt": (SAMPLE_TECHSUPPORT + "\n> show interface management\nIp address: 192.0.2.2\n").encode("utf-8"),
        "var/log/pan/show_log_system.log": SAMPLE_LOG.encode("utf-8"),
    })
    up = client.post(
        "/api/tsf/upload",
        data={"file": (io.BytesIO(zip_bytes), "tsf.zip")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 202
    job_id = up.json["job_id"]

    session_id = ""
    deadline = time.time() + 5.0
    while time.time() < deadline:
        prog = client.get(f"/api/tsf/progress/{job_id}").json
        if prog["status"] == "done":
            session_id = prog["session_id"]
            break
        time.sleep(0.02)
    assert session_id

    # In-file search
    fsearch = client.get(
        f"/api/tsf/file/search?session_id={session_id}&path=techsupport.txt&q=PA-820"
    ).json
    assert fsearch["success"] is True
    assert len(fsearch["matches"]) >= 1

    # Smart search
    ssearch = client.post(
        "/api/tsf/smart-search",
        json={"session_id": session_id, "query": "proposal, synchronized", "mode": "Any keyword"},
    ).json
    assert ssearch["success"] is True
    assert len(ssearch["matches"]) >= 2

    # Health + lifecycle + exports
    health_resp = client.get(f"/api/tsf/health?session_id={session_id}").json
    assert health_resp["success"] is True
    assert health_resp["scanned"] == 1
    assert health_resp["lifecycle"] is not None
    assert health_resp["snapshots"][0]["Kind"] == "Management"
    assert health_resp["snapshots"][0]["Rows"][0]["Fields"]["Value"] == "192.0.2.2"

    for fmt, prefix in [("excel", b"PK"), ("word", b"PK"), ("pdf", b"%PDF")]:
        exp = client.post(
            "/api/tsf/health/export",
            json={"session_id": session_id, "format": fmt, "customer": "TestSite"},
        )
        assert exp.status_code == 200
        assert exp.data[: len(prefix)] == prefix
        exp.close()

    # Events search (Evidence & TAC Bundle)
    ev = client.post(
        "/api/tsf/events/search",
        json={"session_id": session_id, "path_filter": "show_log_system", "query": "error,proposal"},
    ).json
    assert ev["success"] is True
    assert len(ev["events"]) >= 1
    filtered = client.post("/api/tsf/events/search", json={
        "session_id": session_id, "path_filter": "show_log_system", "query": "error,proposal",
        "levels": [], "from_ts": "2026-12-01T00:00",
    })
    assert filtered.status_code == 200
    assert filtered.json["events"] == []
    assert filtered.json["stats"]["stop_reason"] == "no_levels"
    invalid = client.post("/api/tsf/events/search", json={
        "session_id": session_id, "query": "error", "from_ts": "2026-02-30T00:00",
    })
    assert invalid.status_code == 400
    assert invalid.json["success"] is False

    # Log Analyzer on TSF file
    log_res = client.post(
        "/api/tsf/logs/analyze",
        json={"session_id": session_id, "rel_path": "var/log/pan/show_log_system.log"},
    ).json
    assert log_res["success"] is True
    assert log_res["total_rows"] == 8
    assert len(log_res["conversations"]) == 1
    scan_id = log_res["scan_id"]

    rows_resp = client.get(f"/api/tsf/logs/rows?scan_id={scan_id}&view=timeline&page=1").json
    assert rows_resp["success"] is True
    assert rows_resp["total_filtered"] == 8

    log_exp = client.post(
        "/api/tsf/logs/export",
        json={"scan_id": scan_id, "format": "excel", "customer": "TestSite"},
    )
    assert log_exp.status_code == 200
    assert log_exp.data[:2] == b"PK"
    log_exp.close()

    # Standalone log upload into Log Analyzer
    standalone = client.post(
        "/api/tsf/logs/analyze",
        data={"file": (io.BytesIO(SAMPLE_LOG.encode("utf-8")), "standalone.log")},
        content_type="multipart/form-data",
    ).json
    assert standalone["success"] is True
    assert standalone["total_rows"] == 8

    # Cleanup deletes session log scans too
    deleted = client.delete(f"/api/tsf/session/{session_id}")
    assert deleted.status_code == 200
    assert client.get(f"/api/tsf/logs/rows?scan_id={scan_id}").status_code == 404


def test_embedded_configuration_parity_and_owned_comparison(tmp_path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    owner, stranger = app.test_client(), app.test_client()
    original = running()
    a = upload(owner, {"a/running-config.xml": original, "a/mergesp.xml": b"<config/>",
                       "a/show_system_info.txt": b"serial: 1234567890\n"})
    b = upload(owner, {"b/running-config.xml": running("192.0.2.2", "new-rule"),
                       "b/show_system_info.txt": b"serial: 1234567890\n"})
    catalog = owner.get(f"/api/tsf/configuration?session_id={a}")
    assert catalog.status_code == 200
    assert [c["path"] for c in catalog.json["candidates"]] == ["a/running-config.xml"]
    assert catalog.json["excluded"] == ["a/mergesp.xml"]
    payload = {"session_id": a, "path": "a/running-config.xml"}
    opened = owner.post("/api/tsf/configuration/open", json=payload)
    assert opened.status_code == 200, opened.json
    assert "synthetic-secret" not in str(opened.json)
    manual = owner.post("/api/preview", data={"source_vendor": "palo_alto", "defer_details": "true",
        "file": (io.BytesIO(original), "running-config.xml")})
    assert manual.status_code == 200, manual.json
    for key in ("summary", "sections", "deferred_sections", "source_digest"):
        assert opened.json.get(key) == manual.json.get(key)
    evidence = opened.json["source_evidence"]
    base = {"source_vendor": "palo_alto", "source_evidence": evidence,
            "source_digest": opened.json["source_digest"], "evidence_id": opened.json["evidence_id"]}
    # The normal source endpoints use the returned evidence for deferred sections and exports.
    section = owner.post("/api/preview/section", json={**base, "section": "addresses"})
    assert section.status_code == 200, section.json
    workbooks = [owner.post("/api/extract/excel", json={**base, "excel_profile": "full"}),
                 owner.post("/api/extract/excel", data={"source_vendor": "palo_alto", "excel_profile": "full",
                     "file": (io.BytesIO(original), "running-config.xml")})]
    assert all(response.status_code == 200 for response in workbooks)
    books = [load_workbook(io.BytesIO(response.data), read_only=True) for response in workbooks]
    assert books[0].sheetnames == books[1].sheetnames
    def normalize_rows(sheet):
        return [
            row[:2] + ("<timestamp>",) + row[3:] if len(row) > 2 and row[1] == "Generated UTC" else row
            for row in sheet.values
        ]
    assert [normalize_rows(sheet) for sheet in books[0]] == [normalize_rows(sheet) for sheet in books[1]]
    for book in books:
        book.close()
    compare = {**payload, "comparison_session_id": b, "comparison_path": "b/running-config.xml"}
    result = owner.post("/api/tsf/configuration/compare", json=compare)
    assert result.status_code == 200, result.json
    assert result.json["identity"] == "same"
    assert result.json["result"]["summary"]["modified"] >= 1
    assert result.json["result"]["summary"]["added"] >= 1
    assert result.json["result"]["summary"]["removed"] >= 1
    assert "synthetic-secret" not in str(result.json)
    assert stranger.post("/api/tsf/configuration/compare", json=compare).status_code == 403
    assert stranger.get(f"/api/tsf/configuration?session_id={a}").status_code == 403
    assert owner.delete(f"/api/tsf/session/{b}").status_code == 200
    assert owner.post("/api/tsf/configuration/compare", json=compare).status_code == 404
    assert owner.delete(f"/api/tsf/session/{a}").status_code == 200
    assert not list(tmp_path.iterdir())


def test_tac_exports_verify_source_mask_and_preserve_limits(tmp_path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    client, other = app.test_client(), app.test_client()
    source = (b"2026-12-04 12:00:00 connection timed out\n"
              b"password=synthetic-password\n"
              b"<private-key>\nsynthetic-key-content\n</private-key>\n"
              b"-----BEGIN PRIVATE KEY-----\nsynthetic-pem-content\n-----END PRIVATE KEY-----\n"
              b'{"access_token": "synthetic-token"}\n'
              b"2026-12-04 11:00:00 no route found\n"
              b'<entry name="password">\nsynthetic-xml-attribute-content\n</entry>\n')
    sid = upload(client, {"show_log_system.txt": source,
                          "show_system_info.txt": b"hostname: synthetic-fw\nmodel: PA-TEST\nserial: 1234567890\n"})
    payload = {"session_id": sid, "description": "Synthetic incident",
               "findings": "=SUM(1,2)", "steps": "Review selected lines",
               "start": "2026-12-04T10:00", "end": "2026-12-04T13:00",
               "evidence": [{"file": "show_log_system.txt", "line": 1, "end_line": 13,
                             "text": "client-forged-evidence"}]}
    assert other.post("/api/tsf/tac/export", json=payload).status_code == 403
    for fmt in ("text", "excel", "word", "pdf"):
        response = client.post("/api/tsf/tac/export", json={**payload, "format": fmt})
        assert response.status_code == 200, response.json
        if fmt == "excel":
            wb = load_workbook(io.BytesIO(response.data))
            assert "Missing evidence and limits" in wb.sheetnames
            assert all(cell.data_type != "f" for sheet in wb for row in sheet for cell in row)
            rendered = str(wb.sheetnames) + str([list(sheet.values) for sheet in wb])
            wb.close()
        elif fmt == "word":
            doc = Document(io.BytesIO(response.data))
            rendered = "\n".join(p.text for p in doc.paragraphs)
        elif fmt == "pdf":
            assert response.data.startswith(b"%PDF")
            rendered = pdf_streams(response.data).decode("latin-1")
        else:
            rendered = response.data.decode()
        for phrase in ("Incident description", "Incident timeline", "Selected evidence", "Missing evidence and limits",
                       "Synthetic incident", "connection timed out", "no route found", "show_log_system.txt"):
            assert phrase in rendered, (fmt, phrase)
        for secret in ("synthetic-password", "synthetic-key-content", "synthetic-pem-content",
                       "synthetic-token", "synthetic-xml-attribute-content", "client-forged-evidence", "1234567890"):
            assert secret not in rendered, (fmt, secret)
    assert client.post("/api/tsf/tac/export", json={**payload, "format": "invalid"}).status_code == 400
    assert client.post("/api/tsf/tac/export", json={**payload, "start": "2027-01-01T00:00"}).status_code == 400
    for ref in ({"file": "../outside", "line": 1}, {"file": "show_log_system.txt", "line": 0}):
        assert client.post("/api/tsf/tac/export", json={**payload, "evidence": [ref]}).status_code == 400
    partial = client.post("/api/tsf/tac/export", json={**payload, "format": "text",
        "evidence": [{"file": "show_log_system.txt", "line": 1, "end_line": 50}]})
    assert b"Partial evidence" in partial.data
    block = client.post("/api/tsf/tac/export", json={**payload, "format": "text",
        "evidence": [{"file": "show_log_system.txt", "line": 12}]})
    assert b"synthetic-xml-attribute-content" not in block.data
    assert client.delete(f"/api/tsf/session/{sid}").status_code == 200
    assert client.post("/api/tsf/tac/export", json=payload).status_code == 404
    assert not list(tmp_path.iterdir())


def test_pm_checklist_routes_and_excel_export():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    fg_payload = {
        "source_vendor": "fortigate",
        "source": {"vendor": "fortigate", "source_text": FG_PM_PASS_CONF, "source_name": "fg.conf"},
    }
    pa_payload = {
        "source_vendor": "palo_alto",
        "source": {"vendor": "palo_alto", "source_text": PA_PM_PASS_XML, "source_name": "pa.xml"},
    }

    fg_resp = client.post("/api/source/pm-lookup", json=fg_payload)
    assert fg_resp.status_code == 200
    fg_data = fg_resp.get_json()
    assert fg_data["success"] is True
    assert fg_data["summary"]["total"] == 15

    pa_resp = client.post("/api/source/pm-lookup", json=pa_payload)
    assert pa_resp.status_code == 200
    assert pa_resp.get_json()["summary"]["total"] == 10

    bad_resp = client.post(
        "/api/source/pm-lookup",
        json={"source_vendor": "checkpoint", "source": {"vendor": "checkpoint", "source_text": ""}},
    )
    assert bad_resp.status_code == 400

    export_resp = client.post("/api/source/pm-lookup/export", json=fg_payload)
    assert export_resp.status_code == 200
    assert "spreadsheetml" in export_resp.headers.get("Content-Type", "")
    assert "fortigate_pm_lookup.xlsx" in export_resp.headers.get("Content-Disposition", "")

    wb = load_workbook(io.BytesIO(export_resp.data))
    assert wb.sheetnames == ["PM Lookup"]
    ws = wb["PM Lookup"]
    assert ws["A5"].value == "No."
    assert ws["F5"].value == "Recommendation / Follow-up"
    assert ws["A6"].value == "1.1"
    assert ws["C20"].value == "Backup Configurations"


def test_where_used_http_endpoints_and_secret_redaction():
    client = create_app({"TESTING": True}).test_client()

    fg_resp = client.post(
        "/api/fg/where-used",
        json={"source": {"vendor": "fortigate", "source_text": FG_WHERE_USED_SAMPLE}, "query": "10.10.1.5"},
    )
    assert fg_resp.status_code == 200
    fg_body = fg_resp.get_json()
    assert fg_body["success"] is True
    assert fg_body["vendor"] == "fortigate"
    assert fg_body["total_matches"] >= 4
    assert "SUPER_SECRET_FG_PSK" not in json.dumps(fg_body)

    pa_resp = client.post(
        "/api/pa/where-used",
        json={"source": {"vendor": "palo_alto", "source_text": PA_WHERE_USED_SAMPLE}, "query": "10.10.1.55"},
    )
    assert pa_resp.status_code == 200
    pa_body = pa_resp.get_json()
    assert pa_body["success"] is True
    assert pa_body["vendor"] == "palo_alto"
    assert "PA_RANGE" in pa_body["resolved_objects"]
    assert "PA_SECRET_ONE" not in json.dumps(pa_body)

    bad = client.post(
        "/api/source/where-used",
        json={
            "source_vendor": "fortigate",
            "source": {"vendor": "fortigate", "source_text": FG_WHERE_USED_SAMPLE},
            "query": "   ",
        },
    )
    assert bad.status_code == 400


def test_overview_pan_os_and_unsupported_vendor():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    payload = {"source_vendor": "palo_alto",
               "source": {"vendor": "palo_alto", "source_text": PA_PM_PASS_XML, "source_name": "pa.xml"}}
    overview = client.post("/api/source/overview", json=payload)
    assert overview.status_code == 200
    audit = client.post("/api/source/audit", json=payload)
    assert audit.status_code == 200
    assert overview.get_json()["exposure"] == audit.get_json()["exposure"]
    assert overview.get_json()["posture"] == audit.get_json()["posture"]
    assert client.post("/api/source/overview", json={"source_vendor": "checkpoint"}).status_code == 400


def test_simulator_endpoints_fortigate_and_paloalto():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    fg_src = {"vendor": "fortigate", "source_text": _FG_CONF, "source_name": "fg1.conf"}
    pa_src = {"vendor": "palo_alto", "source_text": _PA_XML, "source_name": "pa1.xml"}

    # Policy lookup
    r = client.post("/api/source/policy-lookup", json={
        "source_vendor": "fortigate",
        "source": fg_src,
        "src_iface": "internal",
        "dst_iface": "wan1",
        "src_addr": "10.10.0.10",
        "dst_addr": "8.8.8.8",
        "protocol": "tcp/443",
    })
    assert r.status_code == 200
    assert r.get_json()["matched"] is True

    r_pa = client.post("/api/source/policy-lookup", json={
        "source_vendor": "palo_alto",
        "source": pa_src,
        "src_zone": "trust",
        "dst_zone": "untrust",
        "src_addr": "10.10.0.10",
        "dst_addr": "8.8.8.8",
        "protocol": "tcp",
        "dst_port": "443",
    })
    assert r_pa.status_code == 200
    assert r_pa.get_json()["matched"] is True

    # Route lookup
    rt = client.post("/api/source/route-lookup", json={
        "source_vendor": "fortigate",
        "source": fg_src,
        "dest_ip": "8.8.8.8",
    })
    assert rt.status_code == 200
    assert rt.get_json()["winner"]["interface"] == "wan1"

    rt_bad = client.post("/api/source/route-lookup", json={
        "source_vendor": "palo_alto",
        "source": pa_src,
        "dest_ip": "bad-ip",
    })
    assert rt_bad.status_code == 200
    assert rt_bad.get_json()["valid"] is False

    # Packet trace
    tr = client.post("/api/source/packet-trace", json={
        "source_vendor": "palo_alto",
        "source": pa_src,
        "src_ip": "10.10.0.10",
        "dst_ip": "8.8.8.8",
        "dst_port": "443",
        "protocol": "tcp",
    })
    assert tr.status_code == 200
    assert tr.get_json()["verdict"] == "ALLOW"

    # Config diff (multipart upload)
    diff_resp = client.post(
        "/api/source/config-diff",
        data={
            "source_vendor": "fortigate",
            "source": json.dumps(fg_src),
            "compare_file": (io.BytesIO(_FG_CONF_2.encode("utf-8")), "fg2.conf"),
        },
        content_type="multipart/form-data",
    )
    assert diff_resp.status_code == 200
    diff_data = diff_resp.get_json()
    assert diff_data["has_diff"] is True
    assert diff_data["summary"]["modified"] == 1

    # Cross-vendor mismatch rejected with 400
    cross = client.post(
        "/api/source/config-diff",
        data={
            "source_vendor": "fortigate",
            "source": json.dumps(fg_src),
            "compare_file": (io.BytesIO(_PA_XML.encode("utf-8")), "pa.xml"),
        },
        content_type="multipart/form-data",
    )
    assert cross.status_code == 400

    # Unsupported vendor rejected with 400
    bad_vendor = client.post("/api/source/policy-lookup", json={
        "source_vendor": "checkpoint",
        "source": {"vendor": "checkpoint", "source_text": ""},
    })
    assert bad_vendor.status_code == 400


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


def test_ssl_to_ipsec_endpoint_fortigate_and_validation():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()

    resp = client.post(
        "/api/source/ssl-to-ipsec",
        json={
            "source_vendor": "fortigate",
            "source": {"vendor": "fortigate", "source_text": _FG_SSL_CONF, "source_name": "fg.conf"},
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert data["has_ssl_vpn"] is True
    assert data["vdom"] == "root"
    assert data["primary_pool"] == "SSLVPN_ADDR"
    assert len(data["ssl_policies"]) == 1
    assert "config vpn ipsec phase1-interface" in data["cli_draft"]
    assert len(data["gui_rows"]) > 0
    assert len(data["forticlient_rows"]) > 0
    assert len(data["cutover_rows"]) == 5

    pa_resp = client.post(
        "/api/source/ssl-to-ipsec",
        json={
            "source_vendor": "palo_alto",
            "source": {"vendor": "palo_alto", "source_text": _SSL_PA_XML, "source_name": "pa.xml"},
        },
    )
    assert pa_resp.status_code == 400
    assert pa_resp.get_json()["success"] is False

    bad_resp = client.post("/api/source/ssl-to-ipsec", data="not json", content_type="application/json")
    assert bad_resp.status_code == 400
    assert bad_resp.get_json()["success"] is False


@pytest.mark.integration
def test_native_collectors_reach_preview_and_excel(monkeypatch):
    samples = {
        "juniper_srx": "set system host-name branch\nset interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
        "cisco_ftd": json.dumps({"format": "cisco-fmc-rest-export-v1", "source": "fmc-rest-api", "domain": {"id": "d1", "name": "Global"}, "objects": {"hosts": [{"id": "h1", "name": "host-1", "value": "192.0.2.1"}]}, "access_policies": [], "nat_policies": []}),
        "checkpoint": json.dumps({"format": "checkpoint-export-v1", "responses": [{"command": "show-hosts", "data": {"objects": [{"uid": "h1", "name": "host-1", "ipv4-address": "192.0.2.1"}], "from": 1, "to": 1, "total": 1}, "collection_status": "SUCCESS_WITH_DATA"}]}),
    }
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    for vendor, source in samples.items():
        monkeypatch.setattr(source_collectors.get(vendor), "collect", lambda options, vendor=vendor, source=source: CollectedSource(vendor, source, f"live-{vendor}.json", "test"))
        payload = _payload()
        payload["vendor"] = vendor
        response = client.post("/api/collection/collect", json=payload)
        assert response.status_code == 200, (vendor, response.get_json())
        data = response.get_json()
        assert data["snapshot"] and data["snapshot"]["vendor_id"] == vendor
        excel = client.post("/api/extract/excel", json={"source_vendor": vendor, "source": data["snapshot"]})
        assert excel.status_code == 200, vendor
        assert load_workbook(io.BytesIO(excel.data), read_only=True).sheetnames


@pytest.mark.integration
def test_asa_collection_snapshot_preview_and_excel(monkeypatch):
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    monkeypatch.setattr(source_collectors.get("cisco_asa"), "collect", lambda options: CollectedSource(
        "cisco_asa", SOURCE, "live-cisco-asa.cfg", "ssh", CollectionStatus.SUCCESS,
        {"multi_context": False}, (CollectionPart("running-config", "SUCCESS", True, 1),)
    ))
    response = client.post("/api/collection/collect", json=_payload())
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["collection"]["status"] == "SUCCESS"
    assert payload["snapshot"]
    assert len(payload["source_digest"]) == 64
    assert payload["preview"]["source_digest"] == payload["source_digest"]
    assert "do-not-save" not in str(payload)
    assert "do-not-persist" not in str(payload)

    imported = client.post("/api/collection/snapshot/import", data={"file": (io.BytesIO(json.dumps(payload["snapshot"]).encode()), "snapshot.json")})
    assert imported.status_code == 200
    assert imported.get_json()["snapshot"] == payload["snapshot"]
    assert imported.get_json()["source_digest"] == payload["source_digest"]
    assert imported.get_json()["preview"]["source_digest"] == payload["source_digest"]
    workbook = client.post("/api/extract/excel", json={"source_vendor": "cisco_asa", "source": payload["snapshot"]})
    assert workbook.status_code == 200
    assert "Interfaces" in load_workbook(io.BytesIO(workbook.data), read_only=True).sheetnames
    assert b"do-not-save" not in workbook.data


@pytest.mark.integration
def test_fmc_collection_discover_endpoint(monkeypatch):
    public_client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    assert public_client.post("/api/collection/discover", json={
        "vendor": "cisco_ftd", "connection": {"host": "fmc.example", "port": 443, "username": "u", "password": "p"},
    }).status_code == 403

    local_client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    monkeypatch.setattr(source_collectors.get("cisco_ftd"), "discover", lambda options: {
        "management_mode": "fmc",
        "fmc_version": "7.6.0",
        "domains": [{"uuid": "dom-1", "name": "Global"}],
        "selected_domain": {"id": "dom-1", "name": "Global"},
        "devices": [{"id": "dev-1", "name": "FTD-HQ-01", "model": "FPR-2110"}],
    })
    resp = local_client.post("/api/collection/discover", json={
        "vendor": "cisco_ftd", "connection": {"host": "fmc.example", "port": 443, "username": "u", "password": "secret-pw"},
    })
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert data["discovery"]["devices"][0]["id"] == "dev-1"
    assert "secret-pw" not in str(data)


@pytest.mark.integration
def test_fdm_native_collection_decouples_preview_and_returns_snapshot(monkeypatch):
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    native_payload = json.dumps({
        "format": "cisco-fdm-native-export-v1",
        "source": "fdm-native-full-export",
        "metadata": {"management_mode": "fdm", "software_version": "7.6.0"},
        "collection": {"status": "SUCCESS"},
        "records": [{"type": "networkobject", "id": "n1", "name": "H1", "value": "192.0.2.1"}],
    })
    monkeypatch.setattr(source_collectors.get("cisco_ftd"), "collect", lambda options: CollectedSource(
        "cisco_ftd", native_payload, "live-cisco-fdm.json", "https", CollectionStatus.SUCCESS,
        {"management_mode": "fdm", "fmc_version": "7.6.0", "collection_status": "SUCCESS"},
        (CollectionPart("native_records", "SUCCESS", True, 1),),
    ))
    resp = client.post("/api/collection/collect", json={
        "vendor": "cisco_ftd",
        "connection": {"management_mode": "fdm", "host": "ftd.example", "port": 443, "username": "u", "password": "pw"},
    })
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["success"] is True
    assert body["snapshot"]["vendor_id"] == "cisco_ftd"
    assert body["collection"]["metadata"]["management_mode"] == "fdm"

    from fwmigrate.web_api.source import source_reporters
    uncached_payload = json.dumps({
        "format": "cisco-fdm-native-export-v1",
        "source": "fdm-native-full-export",
        "metadata": {"management_mode": "fdm", "software_version": "7.6.0"},
        "collection": {"status": "SUCCESS"},
        "records": [{"type": "networkobject", "id": "n2", "name": "H2", "value": "192.0.2.2"}],
    })
    monkeypatch.setattr(source_collectors.get("cisco_ftd"), "collect", lambda options: CollectedSource(
        "cisco_ftd", uncached_payload, "live-cisco-fdm.json", "https", CollectionStatus.SUCCESS,
        {"management_mode": "fdm", "fmc_version": "7.6.0", "collection_status": "SUCCESS"},
        (CollectionPart("native_records", "SUCCESS", True, 1),),
    ))
    monkeypatch.setattr(source_reporters.get("cisco_ftd"), "analyze_source", lambda _text: (_ for _ in ()).throw(ValueError("unsupported native")))
    resp_no_preview = client.post("/api/collection/collect", json={
        "vendor": "cisco_ftd",
        "connection": {"management_mode": "fdm", "host": "ftd.example", "port": 443, "username": "u", "password": "pw"},
    })
    assert resp_no_preview.status_code == 200
    body_no_preview = resp_no_preview.get_json()
    assert body_no_preview["success"] is True
    assert body_no_preview["preview"] is None
    assert body_no_preview["snapshot"]["vendor_id"] == "cisco_ftd"


def test_chat_routes_save_key_refresh_models_ask_and_remove(monkeypatch):
    chat_service.chat_store.clear_all()
    calls = []

    def fake_fetch(*, api_key, timeout=20.0):
        return [
            {"id": "gemini-flash-lite-latest", "label": "Gemini Flash-Lite Latest"},
            {"id": "gemini-4-hydrogen", "label": "Gemini 4 Hydrogen"},
            {"id": "gemini-4-helium", "label": "Gemini 4 Helium"},
        ]

    def fake_call(*, api_key, model, messages, max_tokens=4096, timeout=120.0, diagnostics=None):
        calls.append({"model": model})
        if diagnostics is not None:
            diagnostics.update(model=model, finish_reason="stop", prompt_tokens=10, completion_tokens=4)
        return "ALLOW via port1."

    monkeypatch.setattr(chat_providers, "fetch_models", fake_fetch)
    monkeypatch.setattr(chat_providers, "call_google_ai", fake_call)
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    base = "http://127.0.0.1:5000"

    assert client.get("/api/chat", base_url=base).get_json()["configured"] is False
    assert client.post("/api/chat/credentials", base_url=base, json={"api_key": "short"}).status_code == 400

    saved = client.post("/api/chat/credentials", base_url=base, json={"api_key": "AIzaSySyntheticKey123456"})
    assert saved.status_code == 200
    data = saved.get_json()
    assert data["ok"] is True
    assert data["configured"] is True
    assert data["provider"] == "google_ai"
    assert [m["id"] for m in data["models"]] == ["gemini-flash-lite-latest", "gemini-4-hydrogen", "gemini-4-helium"]
    assert "AIzaSySyntheticKey123456" not in json.dumps(data)

    switched = client.post("/api/chat/model", base_url=base, json={"model": "gemini-2.5-pro"})
    assert switched.status_code == 200
    assert switched.get_json()["model"] == "gemini-2.5-pro"

    asked = client.post(
        "/api/chat",
        base_url=base,
        json={
            "question": "Explain NAT evaluation",
            "vendor": "fortigate",
            "filename": "fw.conf",
            "workspace_mode": "general",
        },
    )
    assert asked.status_code == 200
    ask_data = asked.get_json()
    assert ask_data["ok"] is True
    assert ask_data["reply"] == "ALLOW via port1."
    assert calls[-1]["model"] == "gemini-2.5-pro"

    removed = client.delete("/api/chat/credentials", base_url=base)
    assert removed.status_code == 200
    assert removed.get_json()["configured"] is False
    chat_service.chat_store.clear_all()


def test_get_lifecycle_endpoint_fetches_live_and_rejects_unknown_vendor(monkeypatch, _reset_lifecycle_cache):
    import json
    raws = catalog_snapshot._bundled_raws()
    data = json.loads(raws[catalog_snapshot.NAMES[0]])
    data["branches"]["7.4"]["latest"] = "7.4.99"
    raws[catalog_snapshot.NAMES[0]] = json.dumps(data).encode()
    data = json.loads(raws[catalog_snapshot.NAMES[2]])
    data["branches"]["11.1"]["latest"] = "11.1.99"
    raws[catalog_snapshot.NAMES[2]] = json.dumps(data).encode()
    manifest = catalog_snapshot.manifest_for(raws)
    monkeypatch.setattr(catalog_snapshot, "_fetch", lambda name, limit:
                        json.dumps(manifest).encode() if name == "manifest.json" else raws[name])

    client = create_app({"TESTING": True, "LIFECYCLE_CATALOG_ONLINE": True}).test_client()

    fg_live = client.get("/api/lifecycle?vendor=fortigate&model=FG-60F&firmware=7.4.13")
    assert fg_live.status_code == 200
    fg_card = fg_live.get_json()["lifecycle"]
    assert fg_card["needs_live_refresh"] is False
    assert fg_card["badge"]["text"] == "Hardware Unverified"
    assert fg_card["source_label"] == "Online catalog"
    assert any("7.4.99" in row["value"] for row in fg_card["rows"])

    pa_live = client.get("/api/lifecycle?vendor=palo_alto&version=11.1.4-h1&exact=true")
    assert pa_live.status_code == 200
    pa_card = pa_live.get_json()["lifecycle"]
    assert pa_card["needs_live_refresh"] is False
    assert pa_card["badge"]["text"] == "Hardware Compatibility Unverified"
    assert pa_card["badge"]["variant"] == "muted"
    assert pa_card["data_freshness"] == "fresh"
    assert any("11.1.99" in row["value"] for row in pa_card["rows"])

    pa_model = client.get(
        "/api/lifecycle?vendor=palo_alto&model=PA220&version=10.2.10-h4&exact=true"
    ).get_json()["lifecycle"]
    assert pa_model["hardware_status"] == "active"
    assert pa_model["compatibility_status"] == "compatible"
    assert pa_model["rows"]
    assert pa_model["last_successful_update"]

    asa = client.get("/api/lifecycle?vendor=cisco_asa&version=9.22(2)")
    assert asa.status_code == 200
    assert asa.get_json()["lifecycle"]["source_label"] == "Online catalog"
    bad = client.get("/api/lifecycle?vendor=unknown")
    assert bad.status_code == 400


def test_reference_cves_endpoint_uses_di_fetcher(tmp_path: Path, _reset_cve_cache):
    calls: list[str] = []

    def fake_fetcher(url: str, timeout: float, max_bytes: int) -> bytes:
        calls.append(url)
        return _manifest(RELEASE_A) if url == CVE_MONITOR_MANIFEST_URL else _index(RELEASE_A)

    app = create_app({
        "TESTING": True,
        "WEB_MODE": "local",
        "CVE_CACHE_DIR": str(tmp_path),
        "CVE_REFERENCE_FETCHER": fake_fetcher,
    })
    # App startup must NOT make any network requests.
    assert calls == []

    client = app.test_client()
    response = client.get("/api/reference/cves")
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "fresh"
    assert body["release"] == RELEASE_A
    assert len(body["records"]) == 3
    assert calls == [CVE_MONITOR_MANIFEST_URL, build_release_index_url(RELEASE_A)]
