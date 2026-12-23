import io
import json
from importlib import import_module

import pytest
from openpyxl import load_workbook

from fwmigrate.web import create_app

from fwmigrate.web_support.request_source import analyze_request_source

def test_malformed_secret_bearing_source_returns_safe_client_errors():
    client = create_app({"TESTING": True}).test_client()
    source = b'<config><password>ERROR_SECRET_SENTINEL</password>'
    for route in ("/api/preview", "/api/extract/excel"):
        response = client.post(route, data={"source_vendor": "palo_alto",
            "file": (io.BytesIO(source), "invalid.xml")}, content_type="multipart/form-data")
        assert response.status_code == 400
        assert b"ERROR_SECRET_SENTINEL" not in response.data
        assert b"input_value" not in response.data

@pytest.mark.parametrize('route', ['/api/preview', '/api/extract/excel'])
def test_source_decode_errors_do_not_expose_exception_text(monkeypatch, route):
    import fwmigrate.web_api.source as source_api
    from fwmigrate.web_support.reporting import ConfigurationDecodeError

    monkeypatch.setattr(source_api, 'analyze_request_source',
                        lambda *args, **kwargs: (_ for _ in ()).throw(ConfigurationDecodeError('SYNTHETIC_DECODE_SECRET')))
    client = create_app({'TESTING': True}).test_client()
    response = client.post(route, data={'source_vendor': 'fortigate',
        'file': (io.BytesIO(b'valid input'), 'source.conf')})
    assert response.status_code == 400
    payload = response.get_json()
    assert payload['error'] == 'Configuration file is not valid UTF-8.'
    assert payload['stage'] == 'decode'
    assert 'SYNTHETIC_DECODE_SECRET' not in response.get_data(as_text=True)

def test_source_reporting_rejects_oversized_upload_and_inline_evidence(monkeypatch):
    request_source = import_module("fwmigrate.web_support.request_source")
    monkeypatch.setattr(request_source, "MAX_BYTES", 64)
    client = create_app({"TESTING": True}).test_client()
    oversized = b"<config>" + (b"x" * 80) + b"</config>"

    for route in ("/api/preview", "/api/extract/excel"):
        response = client.post(
            route,
            data={
                "source_vendor": "palo_alto",
                "file": (io.BytesIO(oversized), "oversized.xml"),
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 413

    inline = client.post(
        "/api/extract/excel",
        json={
            "source_vendor": "palo_alto",
            "source": {
                "vendor": "palo_alto",
                "source_text": "x" * 65,
            },
        },
    )
    assert inline.status_code == 413


@pytest.mark.parametrize('route', ['/api/preview', '/api/extract/excel'])
@pytest.mark.parametrize('exception_type', [ValueError, KeyError, RuntimeError])
def test_source_failures_keep_synthetic_secrets_private(monkeypatch, caplog, route, exception_type):
    import fwmigrate.web_api.source as source_routes

    def fail(*args, **kwargs):
        raise exception_type('SYNTHETIC_SOURCE_SECRET')

    monkeypatch.setattr(source_routes, 'analyze_request_source', fail)
    response = create_app({'TESTING': True}).test_client().post(route, data={
        'file': (io.BytesIO(b'password SYNTHETIC_SOURCE_SECRET'), 'source.conf'),
    })
    assert response.status_code in {400, 422, 500}
    assert 'SYNTHETIC_SOURCE_SECRET' not in response.get_data(as_text=True) + caplog.text


def test_fortigate_mixed_case_secrets_are_safe_in_snapshot_preview_excel_and_logs(caplog):
    from fwmigrate.collection.contracts import CollectedSource, CollectionStatus
    from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot
    source = ('config system admin\nedit admin\nSET password ENC UPPER_SECRET_SENTINEL\n'
              'ApPeNd private-key "MULTILINE_SECRET_SENTINEL\nTAIL_SECRET_SENTINEL"\n'
              'unset password\nnext\nend\n')
    secrets = ('UPPER_SECRET_SENTINEL', 'MULTILINE_SECRET_SENTINEL', 'TAIL_SECRET_SENTINEL')
    snapshot = make_snapshot(CollectedSource('fortigate', source, 'safe.conf', 'test', CollectionStatus.SUCCESS))
    assert all(secret not in json.dumps(snapshot) for secret in secrets)
    imported = parse_snapshot(json.dumps(snapshot).encode())
    assert all(secret not in imported.source_text for secret in secrets)
    client = create_app({'TESTING': True}).test_client()
    for route in ('/api/preview', '/api/extract/excel'):
        response = client.post(route, data={'source_vendor': 'fortigate',
            'file': (io.BytesIO(json.dumps(snapshot).encode()), 'safe.json')})
        assert response.status_code == 200
        if route.endswith('excel'):
            workbook = load_workbook(io.BytesIO(response.data))
            contents = repr([list(sheet.values) for sheet in workbook])
        else:
            contents = response.get_data(as_text=True)
        assert all(secret not in contents for secret in secrets)
    assert all(secret not in caplog.text for secret in secrets)
