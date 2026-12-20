"""Parameterized Flask web workflow tests for Check Point R81 migration pairs."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import io
import json
import zipfile

import pytest

from tests.support.web import complete_checkpoint_scope, cp_sample_bundle_text


CHECKPOINT_PAIR_CASES = (
    pytest.param(
        "checkpoint_to_fortigate",
        {"target_vdom": "root"},
        "fortigate_config.conf",
        "\nconfig firewall address\nend",
        id="checkpoint_to_fortigate",
    ),
    pytest.param(
        "checkpoint_to_palo_alto",
        {"target_vsys": "vsys1", "virtual_router": "default"},
        "palo_alto_config.set",
        "\nset address Tampered ip-netmask 1.1.1.1/32",
        id="checkpoint_to_palo_alto",
    ),
)


@pytest.fixture
def cp_pair_payload():
    source_text = json.dumps(complete_checkpoint_scope(json.loads(cp_sample_bundle_text())))

    def build(options: dict[str, str]) -> dict:
        return {
            "source": {"vendor": "checkpoint", "source_text": source_text, "source_name": "cp_export.json"},
            "options": options,
        }

    return build


@pytest.mark.parametrize("pair_id,options,config_filename,_tamper_line", CHECKPOINT_PAIR_CASES)
def test_web_checkpoint_workflow_commands_and_bundle(
    local_client, cp_pair_payload, pair_id, options, config_filename, _tamper_line
):
    prefix = f"/api/migration/{pair_id}"
    payload = cp_pair_payload(options)

    req_resp = local_client.post(prefix + "/requirements", json=payload)
    assert req_resp.status_code == 200, req_resp.get_json()
    assert req_resp.get_json()["draft"]["pair_id"] == pair_id

    prep_resp = local_client.post(prefix + "/design/prepare", json=payload)
    assert prep_resp.status_code == 200, prep_resp.get_json()
    prep = prep_resp.get_json()
    draft = prep["draft"]
    selectable = [
        r["key"]
        for r in prep["report"]["items"]
        if r["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}
    ]
    assert selectable

    app_resp = local_client.post(
        prefix + "/design/approve",
        json={**payload, "draft": draft, "selected_items": selectable},
    )
    assert app_resp.status_code == 200, app_resp.get_json()
    approval = app_resp.get_json()["approval"]

    build_resp = local_client.post(prefix + "/build", json={**payload, "approval": approval})
    assert build_resp.status_code == 200, build_resp.get_json()
    artifact = build_resp.get_json()["artifact"]
    assert artifact["deployment_available"] is False

    preview = local_client.post(prefix + "/command-preview", json={"artifact": artifact})
    commands = local_client.post(prefix + "/commands", json={"artifact": artifact})
    bundle = local_client.post(prefix + "/bundle", json={"artifact": artifact, "source": payload["source"]})
    assert preview.status_code == commands.status_code == bundle.status_code == 200
    assert config_filename in commands.headers["Content-Disposition"]
    assert preview.get_json()["text"].encode() == commands.data
    assert hashlib.sha256(commands.data).hexdigest() == artifact["command_sha256"]

    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        assert set(archive.namelist()) == {config_filename, "source_inventory.xlsx"}
        assert archive.read(config_filename) == commands.data
        assert archive.read("source_inventory.xlsx").startswith(b"PK")


@pytest.mark.parametrize("pair_id,options,_config_filename,tamper_line", CHECKPOINT_PAIR_CASES)
def test_web_checkpoint_rejects_tampered_artifact(
    local_client, cp_pair_payload, pair_id, options, _config_filename, tamper_line
):
    prefix = f"/api/migration/{pair_id}"
    payload = cp_pair_payload(options)
    prep = local_client.post(prefix + "/design/prepare", json=payload).get_json()
    draft = prep["draft"]
    selectable = [
        r["key"]
        for r in prep["report"]["items"]
        if r["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}
    ]
    approval = local_client.post(
        prefix + "/design/approve",
        json={**payload, "draft": draft, "selected_items": selectable},
    ).get_json()["approval"]
    artifact = local_client.post(prefix + "/build", json={**payload, "approval": approval}).get_json()["artifact"]

    tampered = deepcopy(artifact)
    tampered["command_text"] += tamper_line
    resp = local_client.post(prefix + "/commands", json={"artifact": tampered})
    assert resp.status_code == 400


@pytest.mark.parametrize("pair_id,options,_config_filename,_tamper_line", CHECKPOINT_PAIR_CASES)
def test_partial_checkpoint_bundle_remains_reportable_but_blocks_conversion(
    local_client, cp_pair_payload, pair_id, options, _config_filename, _tamper_line
):
    prefix = f"/api/migration/{pair_id}"
    payload = cp_pair_payload(options)
    source = json.loads(payload["source"]["source_text"])
    source["collection_completeness"] = {
        "access": {
            "command": "show-access-rulebase", "package": "Standard", "layer": "Network",
            "status": "API_ERROR", "complete": False, "error_message": "A rulebase page failed.",
        }
    }
    partial_payload = {**payload, "source": {**payload["source"], "source_text": json.dumps(source)}}

    review = local_client.post(prefix + "/design/prepare", json=partial_payload)
    assert review.status_code == 200, review.get_json()
    assert any("SOURCE_COLLECTION_INCOMPLETE" in row["blockers"] for row in review.get_json()["report"]["items"])
    approve = local_client.post(
        prefix + "/design/approve",
        json={
            **partial_payload,
            "draft": review.get_json()["draft"],
            "selected_items": [row["key"] for row in review.get_json()["report"]["items"]],
        },
    )
    assert approve.status_code == 400

    excel = local_client.post("/api/extract/excel", json={
        "source_vendor": "checkpoint", "source": partial_payload["source"],
    })
    assert excel.status_code == 200
    assert excel.data.startswith(b"PK")
