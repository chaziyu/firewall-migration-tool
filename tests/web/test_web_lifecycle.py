"""Web API and Excel export tests for FortiGate and PAN-OS lifecycle reporting."""

from __future__ import annotations

import io
import pytest
from openpyxl import load_workbook

from fwmigrate.analysis.maintenance import lifecycle as lifecycle_eval, catalog_snapshot
from fwmigrate.web import create_app


@pytest.fixture(autouse=True)
def _reset_cache(monkeypatch):
    monkeypatch.delenv("DISABLE_ONLINE_CHECKS", raising=False)
    monkeypatch.delenv("FWMIGRATE_DISABLE_ONLINE_CHECKS", raising=False)
    monkeypatch.setattr(lifecycle_eval, "_persistent_cache_path", None)
    monkeypatch.setattr(lifecycle_eval, "urlopen", lambda *args, **kwargs: (_ for _ in ()).throw(OSError("Network disabled in web tests")))
    monkeypatch.setattr(catalog_snapshot, "_fetch", lambda *args: (_ for _ in ()).throw(OSError("Network disabled")))
    lifecycle_eval.clear_lifecycle_cache()
    yield
    lifecycle_eval.clear_lifecycle_cache()


FORTIGATE_CONFIG = """#config-version=FGT60F-7.4.13-FW-build2999-260101:opmode=0:vdom=0:user=admin
#serial_number=FGT60FTK21099999
config system global
    set hostname "edge-fg"
end
config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
end
"""

PANOS_EXACT_XML = """<config version="11.1.0" detail-version="11.1.4-h1">
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>pa-edge</hostname>
        </system>
      </deviceconfig>
    </entry>
  </devices>
</config>"""

PANOS_SCHEMA_ONLY_XML = """<config version="11.1.0">
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>pa-schema</hostname>
        </system>
      </deviceconfig>
    </entry>
  </devices>
</config>"""


def test_preview_includes_nonblocking_lifecycle_without_network(monkeypatch):
    def _fail_network(*_args, **_kwargs):
        raise AssertionError("Preview must not perform outbound HTTP calls")

    monkeypatch.setattr(catalog_snapshot, "_fetch", _fail_network)

    monkeypatch.setattr(lifecycle_eval, "_fetch_endoflife_branches", _fail_network)
    monkeypatch.setattr(lifecycle_eval, "_fetch_fortinet_rss_latest", _fail_network)
    monkeypatch.setattr(lifecycle_eval, "_fetch_panos_endoflife_branches", _fail_network)

    client = create_app({"TESTING": True, "LIFECYCLE_CATALOG_ONLINE": True}).test_client()

    fg_resp = client.post(
        "/api/preview",
        data={"source_vendor": "fortigate", "file": (io.BytesIO(FORTIGATE_CONFIG.encode()), "fg.conf")},
        content_type="multipart/form-data",
    )
    assert fg_resp.status_code == 200
    fg_body = fg_resp.get_json()
    fg_card = fg_body["summary"]["lifecycle"]
    assert fg_card["id"] == "fg_lifecycle_card"
    assert fg_card["needs_live_refresh"] is True
    assert fg_card["refresh_params"] == {
        "vendor": "fortigate",
        "model": "FG-60F",
        "firmware": "7.4.13",
    }
    assert "FGT60FTK21099999" not in str(fg_card)

    pa_resp = client.post(
        "/api/preview",
        data={"source_vendor": "palo_alto", "file": (io.BytesIO(PANOS_EXACT_XML.encode()), "pa.xml")},
        content_type="multipart/form-data",
    )
    assert pa_resp.status_code == 200
    pa_body = pa_resp.get_json()
    assert pa_body["source_version"] == "11.1.0"
    assert pa_body["detail_version"] == "11.1.4-h1"
    pa_card = pa_body["summary"]["lifecycle"]
    assert pa_card["id"] == "pa_lifecycle_card"
    assert pa_card["needs_live_refresh"] is True
    assert pa_card["refresh_params"] == {
        "vendor": "palo_alto",
        "version": "11.1.4-h1",
        "exact": True,
        "model": "",
    }

    pa_schema_resp = client.post(
        "/api/preview",
        data={"source_vendor": "palo_alto", "file": (io.BytesIO(PANOS_SCHEMA_ONLY_XML.encode()), "pa2.xml")},
        content_type="multipart/form-data",
    )
    assert pa_schema_resp.status_code == 200
    pa_schema_card = pa_schema_resp.get_json()["summary"]["lifecycle"]
    assert pa_schema_card["refresh_params"]["exact"] is False
    current_version = next(row["value"] for row in pa_schema_card["rows"] if row["label"] == "Current PAN-OS")
    assert "XML schema version" in current_version


def test_get_lifecycle_endpoint_fetches_live_and_rejects_unknown_vendor(monkeypatch):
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


def test_excel_export_writes_offline_lifecycle_rows_without_network(monkeypatch):
    def _fail_network(*_args, **_kwargs):
        raise AssertionError("Excel export must not perform outbound HTTP calls")

    monkeypatch.setattr(catalog_snapshot, "_fetch", _fail_network)

    monkeypatch.setattr(lifecycle_eval, "_fetch_endoflife_branches", _fail_network)
    monkeypatch.setattr(lifecycle_eval, "_fetch_fortinet_rss_latest", _fail_network)
    monkeypatch.setattr(lifecycle_eval, "_fetch_panos_endoflife_branches", _fail_network)

    client = create_app({"TESTING": True, "LIFECYCLE_CATALOG_ONLINE": True}).test_client()

    fg_xlsx = client.post(
        "/api/extract/excel",
        data={
            "source_vendor": "fortigate",
            "excel_profile": "fast",
            "file": (io.BytesIO(FORTIGATE_CONFIG.encode()), "fg.conf"),
        },
        content_type="multipart/form-data",
    )
    assert fg_xlsx.status_code == 200
    fg_wb = load_workbook(io.BytesIO(fg_xlsx.data), read_only=True)
    fg_summary = [row[:3] for row in fg_wb["Summary"].iter_rows(values_only=True)]
    fg_wb.close()
    assert any(row[0] == "Lifecycle & Firmware" and row[1] == "Hardware Model" and row[2] == "FortiGate-60F"
               for row in fg_summary if len(row) >= 3)

    pa_xlsx = client.post(
        "/api/extract/excel",
        data={
            "source_vendor": "palo_alto",
            "excel_profile": "fast",
            "file": (io.BytesIO(PANOS_EXACT_XML.encode()), "pa.xml"),
        },
        content_type="multipart/form-data",
    )
    assert pa_xlsx.status_code == 200
    pa_wb = load_workbook(io.BytesIO(pa_xlsx.data), read_only=True)
    pa_summary = [row[:3] for row in pa_wb["Summary"].iter_rows(values_only=True)]
    pa_wb.close()
    assert any(row[0] == "Lifecycle & Firmware" and row[1] == "Current PAN-OS" and "11.1.4-h1" in str(row[2])
               for row in pa_summary if len(row) >= 3)


def test_persistent_lifecycle_cache_is_local_deployment_only(tmp_path, monkeypatch):
    configured = []
    monkeypatch.setattr(catalog_snapshot, "configure", lambda storage_dir, **kwargs: configured.append(storage_dir))
    create_app({"TESTING": True, "WEB_MODE": "public"})
    assert configured[-1] is None
    create_app({"TESTING": True, "WEB_MODE": "local", "LIFECYCLE_CACHE_DIR": str(tmp_path)})
    assert configured[-1] == str(tmp_path)
