import base64
import io
import json
import pytest

pytestmark = pytest.mark.integration

from openpyxl import load_workbook

from fwmigrate.collection import CollectedSource, CollectionPart, CollectionStatus, source_collectors
from fwmigrate.web import create_app


SOURCE = "hostname asa\nusername admin password 0 do-not-save\ninterface GigabitEthernet0/1\n nameif outside\n ip address 203.0.113.1 255.255.255.0\n"


def _payload(password="do-not-persist"):
    return {"vendor": "cisco_asa", "connection": {
        "host": "192.0.2.1", "port": 22, "username": "admin", "password": password,
    }}


def test_connection_failure_does_not_return_credentials(monkeypatch):
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    monkeypatch.setattr(source_collectors.get("cisco_asa"), "test_connection", lambda options: (_ for _ in ()).throw(RuntimeError(options["password"])))
    response = client.post("/api/collection/test", json=_payload())
    assert response.status_code == 502
    assert b"do-not-persist" not in response.data


def test_collect_failure_does_not_return_credentials(monkeypatch):
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    monkeypatch.setattr(source_collectors.get("cisco_asa"), "collect", lambda options: (_ for _ in ()).throw(ValueError(options["password"])))
    response = client.post("/api/collection/collect", json=_payload())
    assert response.status_code == 502
    assert b"do-not-persist" not in response.data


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


def test_collection_snapshot_rejects_more_than_the_outer_part_limit():
    from fwmigrate.collection.snapshot import make_snapshot

    source = CollectedSource("fortigate", "config system global\nend\n", "large.conf", "ssh",
                             CollectionStatus.SUCCESS,
                             parts=tuple(CollectionPart(f"resource/{index}", "EMPTY", True, 0) for index in range(501)))

    with pytest.raises(ValueError, match="too many resource parts"):
        make_snapshot(source)


def test_collection_validates_vendor_and_port():
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    sources = {item["vendor_id"]: item for item in client.get("/api/vendors").get_json()["sources"]}
    assert sources["juniper_srx"]["collection"]["connection_fields"][1]["default"] == 22
    for vendor in ('cisco_ftd', 'checkpoint'):
        assert 'verify_tls' not in {
            field['name'] for field in sources[vendor]['collection']['connection_fields']
        }
    assert sources["palo_alto"]["live_collection"] is False
    assert client.post("/api/collection/collect", json={**_payload(), "vendor": "palo_alto"}).status_code == 400
    assert client.post("/api/collection/test", json={**_payload(), "connection": {**_payload()["connection"], "port": 70000}}).status_code == 400


def test_partial_collection_keeps_preview(monkeypatch):
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    monkeypatch.setattr(source_collectors.get("cisco_asa"), "collect", lambda options: CollectedSource(
        "cisco_asa", SOURCE, "live-cisco-asa.cfg", "ssh", CollectionStatus.PARTIAL, warnings=("Some source unavailable",)
    ))
    response = client.post("/api/collection/collect", json=_payload())
    assert response.status_code == 200
    assert response.get_json()["collection"]["status"] == "PARTIAL"
    assert response.get_json()['snapshot']['status'] == 'PARTIAL'
    assert response.get_json()['snapshot']['warnings'] == ['Some source unavailable']


def test_partial_asa_snapshot_keeps_excel_preview_but_blocks_migration():
    from fwmigrate.collection.snapshot import make_snapshot

    client = create_app({'TESTING': True}).test_client()
    snapshot = make_snapshot(CollectedSource('cisco_asa', SOURCE, 'partial.cfg', 'ssh', CollectionStatus.PARTIAL,
                                             {'multi_context': False}, (CollectionPart('running-config', 'PARTIAL', False, 1),)))
    excel = client.post('/api/extract/excel', json={'source_vendor': 'cisco_asa', 'source': snapshot})
    assert excel.status_code == 200
    for path in ('/api/migration/cisco_asa_to_fortigate/review',
                 '/api/migration/cisco_asa_to_palo_alto/review'):
        response = client.post(path, json={'source': snapshot})
        assert response.status_code == 400
        if 'cisco_ftd' not in path:
            assert 'complete live collection' in response.get_json()['error']


def test_partial_fortigate_snapshot_blocks_migration_but_manual_upload_is_allowed():
    from fwmigrate.collection.snapshot import make_snapshot
    source = 'config system interface\n edit "port1"\n next\nend\n'
    client = create_app({'TESTING': True}).test_client()
    snapshot = make_snapshot(CollectedSource('fortigate', source, 'partial.conf', 'ssh', CollectionStatus.PARTIAL))
    for path in ('/api/migration/design/prepare', '/api/migration/design/generate'):
        response = client.post(path, json={'source': snapshot})
        assert response.status_code == 400
        assert 'complete live collection' in response.get_json()['error']
    manual = client.post('/api/preview', data={'file': (io.BytesIO(source.encode()), 'manual.conf')})
    assert manual.status_code == 200
    assert client.post('/api/migration/design/prepare', json={'source': manual.get_json()['source_evidence'],
        'workflow_mode': 'OFFLINE_EXPORT', 'workspace_review': True}).status_code == 200


def test_failed_collection_is_rejected(monkeypatch):
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    monkeypatch.setattr(source_collectors.get("cisco_asa"), "collect", lambda options: CollectedSource(
        "cisco_asa", SOURCE, "failed.cfg", "ssh", CollectionStatus.FAILED
    ))
    assert client.post("/api/collection/collect", json=_payload()).status_code == 502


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


def test_remote_live_collection_is_disabled_without_explicit_opt_in(monkeypatch):
    client = create_app({"TESTING": True, "WEB_MODE": "local", "ALLOW_REMOTE_COLLECTION": False}).test_client()

    def unexpected(_options):
        pytest.fail("Non-loopback requests must not reach device transport")

    monkeypatch.setattr(source_collectors.get("cisco_asa"), "test_connection", unexpected)
    remote = {"REMOTE_ADDR": "198.51.100.20"}

    for response in (
        client.get("/api/vendors", environ_base=remote),
        client.post("/api/collection/test", json=_payload(), environ_base=remote),
    ):
        assert response.status_code == 403
        assert response.get_json()["error"] == "Only loopback HTTP requests are supported"


def test_legacy_remote_live_collection_opt_in_cannot_enable_access(monkeypatch):
    client = create_app({
        "TESTING": True,
        "WEB_MODE": "local",
        "ALLOW_REMOTE_COLLECTION": True,
        "WEB_AUTH_PASSWORD": "test-web-secret",
    }).test_client()

    def unexpected(_options):
        pytest.fail("Legacy hosted settings must not enable device transport")

    monkeypatch.setattr(source_collectors.get("cisco_asa"), "test_connection", unexpected)
    remote = {"REMOTE_ADDR": "198.51.100.20"}
    token = base64.b64encode(b"fwmigrate:test-web-secret").decode()
    headers = {"Authorization": f"Basic {token}", "X-Forwarded-For": "127.0.0.1"}

    for response in (
        client.get("/api/vendors", headers=headers, environ_base=remote),
        client.post("/api/collection/test", json=_payload(), headers=headers, environ_base=remote),
    ):
        assert response.status_code == 403
        assert response.get_json()["error"] == "Only loopback HTTP requests are supported"


def test_remote_live_collection_opt_in_without_web_auth_stays_disabled():
    client = create_app({"TESTING": True, "ALLOW_REMOTE_COLLECTION": True}).test_client()
    assert client.post('/api/collection/test', json=_payload()).status_code == 403
