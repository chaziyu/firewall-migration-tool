"""Flask web workflow tests for Check Point R81 -> Palo Alto PAN-OS 11.1."""

from copy import deepcopy
import hashlib
import io
import json
import zipfile

import pytest



from tests.support.web import cp_sample_bundle_text


PREFIX = "/api/migration/checkpoint_to_palo_alto"


@pytest.fixture
def cp_pan_client(local_client):
    payload = {
        "source": {"vendor": "checkpoint", "source_text": cp_sample_bundle_text(), "source_name": "cp_export.json"},
        "options": {"target_vsys": "vsys1", "virtual_router": "default"},
    }
    return local_client, payload


def test_web_cp_to_pan_workflow_commands_and_bundle(cp_pan_client):
    client, payload = cp_pan_client

    req_resp = client.post(PREFIX + "/requirements", json=payload)
    assert req_resp.status_code == 200, req_resp.get_json()
    assert req_resp.get_json()["draft"]["pair_id"] == "checkpoint_to_palo_alto"

    prep_resp = client.post(PREFIX + "/design/prepare", json=payload)
    assert prep_resp.status_code == 200, prep_resp.get_json()
    prep = prep_resp.get_json()
    draft = prep["draft"]
    selectable = [
        r["key"]
        for r in prep["report"]["items"]
        if r["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}
    ]
    assert selectable

    app_resp = client.post(PREFIX + "/design/approve", json={**payload, "draft": draft, "selected_items": selectable})
    assert app_resp.status_code == 200, app_resp.get_json()
    approval = app_resp.get_json()["approval"]

    build_resp = client.post(PREFIX + "/build", json={**payload, "approval": approval})
    assert build_resp.status_code == 200, build_resp.get_json()
    artifact = build_resp.get_json()["artifact"]
    assert artifact["deployment_available"] is False

    preview = client.post(PREFIX + "/command-preview", json={"artifact": artifact})
    commands = client.post(PREFIX + "/commands", json={"artifact": artifact})
    bundle = client.post(PREFIX + "/bundle", json={"artifact": artifact, "source": payload["source"]})
    assert preview.status_code == commands.status_code == bundle.status_code == 200
    assert "palo_alto_config.set" in commands.headers["Content-Disposition"]
    assert preview.get_json()["text"].encode() == commands.data
    assert hashlib.sha256(commands.data).hexdigest() == artifact["command_sha256"]

    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        assert set(archive.namelist()) == {"palo_alto_config.set", "source_inventory.xlsx"}
        assert archive.read("palo_alto_config.set") == commands.data
        assert archive.read("source_inventory.xlsx").startswith(b"PK")


def test_web_cp_to_pan_rejects_tampered_artifact(cp_pan_client):
    client, payload = cp_pan_client
    prep = client.post(PREFIX + "/design/prepare", json=payload).get_json()
    draft = prep["draft"]
    selectable = [
        r["key"]
        for r in prep["report"]["items"]
        if r["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}
    ]
    approval = client.post(PREFIX + "/design/approve", json={**payload, "draft": draft, "selected_items": selectable}).get_json()["approval"]
    artifact = client.post(PREFIX + "/build", json={**payload, "approval": approval}).get_json()["artifact"]

    tampered = deepcopy(artifact)
    tampered["command_text"] += "\nset address Tampered ip-netmask 1.1.1.1/32"
    resp = client.post(PREFIX + "/commands", json={"artifact": tampered})
    assert resp.status_code == 400


def test_partial_checkpoint_bundle_remains_reportable_but_blocks_conversion(cp_pan_client):
    client, payload = cp_pan_client
    source = json.loads(payload["source"]["source_text"])
    source["collection_completeness"] = {
        "access": {
            "command": "show-access-rulebase", "package": "Standard", "layer": "Network",
            "status": "API_ERROR", "complete": False, "error_message": "A rulebase page failed.",
        }
    }
    partial_text = json.dumps(source)
    partial_payload = {**payload, "source": {**payload["source"], "source_text": partial_text}}

    review = client.post(PREFIX + "/design/prepare", json=partial_payload)
    assert review.status_code == 200, review.get_json()
    assert any("SOURCE_COLLECTION_INCOMPLETE" in row["blockers"] for row in review.get_json()["report"]["items"])
    approve = client.post(PREFIX + "/design/approve", json={
        **partial_payload,
        "draft": review.get_json()["draft"],
        "selected_items": [row["key"] for row in review.get_json()["report"]["items"]],
    })
    assert approve.status_code == 400

    excel = client.post("/api/extract/excel", json={
        "source_vendor": "checkpoint", "source": partial_payload["source"],
    })
    assert excel.status_code == 200
    assert excel.data.startswith(b"PK")
