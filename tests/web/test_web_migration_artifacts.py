from tests.support.web import generate_migration, generation_payload
import hashlib
import io
import zipfile
from pathlib import Path

from fwmigrate.web import create_app


FIXTURE = Path(__file__).parents[1] / "fixtures" / "fortigate" / "palo_alto_mvp.conf"
MAPPING = {
    "vdoms": {"root": {"vsys": "vsys1", "virtual_router": "default"}},
    "interfaces": {"root": {
        "lan": {"target_interface": "ethernet1/1", "target_zone": "trust"},
        "wan": {"target_interface": "ethernet1/2", "target_zone": "untrust"},
        "trust": {"target_zone": "trust"},
        "untrust": {"target_zone": "untrust"},
    }},
}


def test_prepare_reuses_requirements_and_serializes_once(monkeypatch):
    from importlib import import_module
    from unittest.mock import Mock
    from fwmigrate.conversion.fortigate_to_palo_alto.requirements import build_mapping_requirements
    from fwmigrate.web_api import migration

    client = create_app({'TESTING': True}).test_client()
    payload = {'source': {'vendor': 'fortigate', 'source_text': FIXTURE.read_text()},
               'workflow_mode': 'OFFLINE_EXPORT'}
    for overrides in ({}, {'root': {'HTTPS': 'renamed-https'}}):
        payload['service_name_overrides'] = overrides
        expected = client.post('/api/migration/design/prepare', json=payload).get_json()
        client.application.extensions['analysis_cache'].release_derived()
        requirements = Mock(wraps=build_mapping_requirements)
        jsonify = Mock(wraps=migration.jsonify)
        with monkeypatch.context() as patch:
            for module in ('application', 'design.deterministic', 'planner', 'design.graph', 'requirements'):
                patch.setattr(import_module('fwmigrate.conversion.fortigate_to_palo_alto.' + module),
                              'build_mapping_requirements', requirements)
            patch.setattr(migration, 'jsonify', jsonify)
            response = client.post('/api/migration/design/prepare', json=payload)
        assert response.status_code == 200
        assert response.get_json() == expected
        assert expected['draft']['configuration']
        requirements.assert_called_once()
        assert requirements.call_args.kwargs == {'include_configuration': True, 'planning_scope': 'full'}
        jsonify.assert_called_once()


def test_mixed_policy_match_stays_blocked_and_visible_in_review_and_bundle():
    client = create_app({'TESTING': True}).test_client()
    source_text = FIXTURE.read_bytes().replace(b'set srcaddr "web-host"',
        b'set srcaddr "web-host"\n        set srcaddr6 "v6-source"\n        set nat enable')
    source = client.post('/api/preview', data={
        'file': (io.BytesIO(source_text), 'mixed.conf')}).get_json()['source_evidence']
    prepared = generation_payload(client, {'source': source, 'mapping': MAPPING})
    draft = client.post('/api/migration/design/prepare', json={
        key: value for key, value in prepared.items() if key not in {'draft_digest', 'selected_groups'}}).get_json()['draft']
    security = [row for row in draft['configuration'] if row['family'] == 'security_rule']
    assert security and all(row['status'] == 'UNSUPPORTED' for row in security)
    result = client.post('/api/migration/design/generate', json=prepared).get_json()
    assert not any('set rulebase security' in command for command in result['artifact']['commands'])
    assert not any('set rulebase nat rules allow-web' in command for command in result['artifact']['commands'])
    blocked = [row for row in result['artifact']['report']['items'] if row['source_kind'] in {'policy', 'source_nat'}]
    assert blocked and all(row['render_disposition'] == 'BLOCK' for row in blocked)
    assert any(row['source_kind'] == 'source_nat' for row in blocked)
    assert any("explicit source srcaddr6 = ['v6-source']" in row['warnings'] for row in blocked)
    bundle = client.post('/api/migration/bundle', json={'source': source, 'artifact': result['artifact']})
    assert bundle.status_code == 200
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        assert set(archive.namelist()) == {'palo_alto_config.set', 'source_inventory.xlsx'}
        assert archive.read('source_inventory.xlsx').startswith(b'PK')


def test_duplicate_interface_imports_cannot_reach_reviewed_artifact_commands():
    from copy import deepcopy

    client = create_app({"TESTING": True}).test_client()
    preview_id = client.post('/api/preview', data={'source_vendor': 'fortigate',
        'file': (io.BytesIO(FIXTURE.read_bytes()), FIXTURE.name)}, content_type='multipart/form-data').get_json()['source_evidence']
    mapping = deepcopy(MAPPING)
    mapping['interfaces']['root']['wan']['target_interface'] = 'ethernet1/1'
    result = generate_migration(client, json={'source': preview_id, 'mapping': mapping}).get_json()
    assert result['plan_status'] != 'READY'
    artifact = {'artifact': result['artifact'], 'source': preview_id}
    command_preview = client.post('/api/migration/command-preview', json=artifact).get_json()
    command_download = client.post('/api/migration/download', json=artifact).data.decode()
    assert 'set network interface' not in command_download
    assert 'set vsys vsys1 zone ' not in command_download
    assert 'set vsys vsys1 rulebase security' not in command_download
    assert 'set vsys vsys1 address web-host' in command_download
    assert command_preview['command_sha256'] == result['artifact']['report']['command_sha256']
    assert command_preview['command_text'] == command_download
    bundle = client.post('/api/migration/bundle', json=artifact)
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        command_file = next(name for name in archive.namelist() if name.endswith('.set'))
        assert archive.read(command_file).decode() == command_download


def test_preview_download_and_bundle_share_one_rendered_artifact():
    client = create_app({"TESTING": True}).test_client()
    preview = client.post("/api/preview", data={
        "file": (io.BytesIO(FIXTURE.read_bytes()), FIXTURE.name),
    }, content_type="multipart/form-data").get_json()
    plan = generate_migration(client, json={
        "source": preview["source_evidence"], "mapping": MAPPING,
    }).get_json()
    assert plan["command_count"] > 0
    assert plan["artifact"]["report"]["render_dispositions"]["CREATE"] > 0
    assert plan["artifact"]["report"]["render_dispositions"].get("REUSE", 0) == 0
    assert all(item["decision_keys"] and "render_disposition" in item for item in plan["artifact"]["report"]["items"])

    payload = {"artifact": plan["artifact"], "source": preview["source_evidence"]}
    command_preview = client.post("/api/migration/command-preview", json=payload)
    download = client.post("/api/migration/download", json=payload)
    bundle_response = client.post("/api/migration/bundle", json=payload)

    assert command_preview.status_code == download.status_code == bundle_response.status_code == 200
    preview_data = command_preview.get_json()
    assert preview_data["command_count"] == plan["command_count"]
    assert hashlib.sha256("\n".join(preview_data["commands"]).encode()).hexdigest() == preview_data["command_sha256"]
    assert preview_data["command_sha256"] == plan["artifact"]["report"]["command_sha256"]
    assert plan["artifact"]["report"]["summary"]["render_dispositions"] == plan["artifact"]["report"]["render_dispositions"]
    assert preview_data["command_text"].encode() == download.data
    with zipfile.ZipFile(io.BytesIO(bundle_response.data)) as archive:
        assert set(archive.namelist()) == {"palo_alto_config.set", "source_inventory.xlsx"}
        assert archive.read("palo_alto_config.set") == download.data


def test_preview_and_download_block_empty_migration_artifact():
    client = create_app({"TESTING": True}).test_client()
    preview = client.post("/api/preview", data={
        "file": (io.BytesIO(FIXTURE.read_bytes()), FIXTURE.name),
    }, content_type="multipart/form-data").get_json()
    plan = client.post("/api/migration/design/generate", json=generation_payload(client, {"source": preview["source_evidence"]}, configuration=False)).get_json()
    payload = {"artifact": plan["artifact"], "source": preview["source_evidence"]}

    assert client.post("/api/migration/command-preview", json=payload).status_code == 422
    assert client.post("/api/migration/download", json=payload).status_code == 422


def test_offline_artifact_never_assumes_destination_reuse():
    client = create_app({"TESTING": True}).test_client()
    text = 'config firewall address\nedit host-a\nset subnet 192.0.2.10 255.255.255.255\nnext\nend\n'
    source = client.post('/api/preview', data={'file': (io.BytesIO(text.encode()), 'source.conf')}).get_json()['source_evidence']
    result = generate_migration(client, json={'source': source}).get_json()
    assert result['plan_status'] == 'READY'
    assert result['render_summary']['reuse'] == 0
    assert result['artifact']['commands'] == ['set vsys vsys1 address host-a ip-netmask 192.0.2.10/32']


def test_artifact_report_contains_safe_offline_review_provenance():
    client = create_app({"TESTING": True}).test_client()
    source = client.post("/api/preview", data={"file": (io.BytesIO(FIXTURE.read_bytes()), FIXTURE.name)}).get_json()["source_evidence"]
    result = generate_migration(client, json={"source": source, "mapping": MAPPING}).get_json()
    report = result["artifact"]["report"]
    assert report["workflow_mode"] == "OFFLINE_EXPORT"
    assert report["target_evidence"] is None
    assert not report["destination_verified"]
    assert report["review"]["target_object_reuse"] == []


def test_compact_plan_keeps_identical_commands_and_exports_after_cache_eviction():
    client = create_app({'TESTING': True}).test_client()
    source = client.post('/api/preview', data={'source_vendor': 'fortigate',
        'file': (io.BytesIO(FIXTURE.read_bytes()), FIXTURE.name)}, content_type='multipart/form-data').get_json()['source_evidence']
    payload = generation_payload(client, {'source': source, 'mapping': MAPPING})
    first_response = client.post("/api/migration/design/generate", json=payload)
    client.application.extensions["analysis_cache"].release_derived()
    second_response = client.post('/api/migration/design/generate', json=payload)
    assert first_response.status_code == second_response.status_code == 200
    first, compact = first_response.get_json(), second_response.get_json()
    assert compact['artifact']['commands'] == first['artifact']['commands']
    assert compact['command_sha256'] == first['command_sha256']
    assert compact['artifact']['report'] == first['artifact']['report'] or (
        compact['artifact']['report']['items'] == first['artifact']['report']['items']
        and compact['artifact']['report']['coverage'] == first['artifact']['report']['coverage'])
    assert 'recommendations' not in compact['artifact']['report']['review']
    assert not {'commands', 'report', 'decision_document', 'decisions'} & compact.keys()
    artifact = {'artifact': compact['artifact'], 'source': source}
    preview = client.post('/api/migration/command-preview', json=artifact).get_json()
    download = client.post('/api/migration/download', json=artifact)
    assert preview['command_sha256'] == compact['command_sha256']
    assert preview['command_text'].encode() == download.data
    bundle = client.post('/api/migration/bundle', json=artifact)
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        assert set(archive.namelist()) == {'palo_alto_config.set', 'source_inventory.xlsx'}
        assert archive.read('palo_alto_config.set') == download.data


