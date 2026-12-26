"""Source-only Check Point web workflow and integrity contracts."""
from copy import deepcopy
import hashlib
import io
import json
import zipfile

import pytest

from tests.support.web import complete_checkpoint_scope, cp_sample_bundle_text


@pytest.fixture
def cp_payload():
    return {"source": {"vendor": "checkpoint", "source_text": json.dumps(
        complete_checkpoint_scope(json.loads(cp_sample_bundle_text()))), "source_name": "cp_export.json"}, "options": {}}


@pytest.mark.parametrize("pair,filename", [
    ("checkpoint_to_fortigate", "fortigate_config.conf"),
    ("checkpoint_to_palo_alto", "palo_alto_config.set"),
])
def test_checkpoint_web_generate_and_download(local_client, cp_payload, pair, filename):
    prefix = "/api/migration/" + pair
    for retired in ("/requirements", "/design/approve", "/build"):
        assert local_client.post(prefix + retired, json=cp_payload).status_code == 404
    prep = local_client.post(prefix + "/design/prepare", json=cp_payload)
    assert prep.status_code == 200, prep.get_json()
    draft = prep.get_json()["draft"]
    assert draft["pair_id"] == pair
    ready = [r["key"] for r in draft["configuration"] if r["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}]
    assert ready
    request = {**cp_payload, "draft_digest": draft["digest"], "selected_groups": ready}
    result = local_client.post(prefix + "/design/generate", json=request)
    assert result.status_code == 200, result.get_json()
    artifact = result.get_json()["artifact"]
    payload = {"source": cp_payload["source"], "artifact": artifact}
    preview = local_client.post(prefix + "/command-preview", json=payload)
    commands = local_client.post(prefix + "/commands", json=payload)
    bundle = local_client.post(prefix + "/bundle", json=payload)
    assert preview.status_code == commands.status_code == bundle.status_code == 200
    assert preview.get_json()["text"].encode() == commands.data
    assert hashlib.sha256(commands.data).hexdigest() == artifact["command_sha256"]
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        assert set(archive.namelist()) == {filename, "source_inventory.xlsx"}
        assert archive.read(filename) == commands.data
    tampered = deepcopy(artifact)
    tampered["commands"].append("tampered")
    assert local_client.post(prefix + "/commands", json={**payload, "artifact": tampered}).status_code == 409
    changed_source = json.loads(cp_payload["source"]["source_text"])
    changed_source["api-version"] = "1.8.2"
    changed = {**cp_payload["source"], "source_text": json.dumps(changed_source)}
    for action in ("command-preview", "commands", "bundle"):
        assert local_client.post(prefix + "/" + action, json={**payload, "source": changed}).status_code == 409
    assert local_client.post(prefix + "/design/generate", json={**request, "options": {"source_domain": "other"}}).status_code == 409
    assert local_client.post(prefix + "/design/generate", json={**request, "selected_groups": [ready[0], ready[0]]}).status_code == 409
    assert local_client.post(prefix + "/design/prepare", json={**cp_payload, "target_source": {}}).status_code == 400


def test_checkpoint_pair_cache_isolation(local_client, cp_payload):
    drafts = []
    for pair in ("checkpoint_to_fortigate", "checkpoint_to_palo_alto"):
        result = local_client.post(f"/api/migration/{pair}/design/prepare", json=cp_payload)
        assert result.status_code == 200
        draft = result.get_json()["draft"]
        assert draft["pair_id"] == pair
        drafts.append(draft)
    assert drafts[0]["digest"] != drafts[1]["digest"]
    assert local_client.post("/api/migration/checkpoint_to_palo_alto/design/generate", json={
        **cp_payload, "draft_digest": drafts[0]["digest"], "selected_groups": ["unknown"],
    }).status_code == 409


@pytest.mark.parametrize("pair", ["checkpoint_to_fortigate", "checkpoint_to_palo_alto"])
def test_partial_checkpoint_remains_reportable(local_client, cp_payload, pair):
    source = json.loads(cp_payload["source"]["source_text"])
    source["collection_completeness"] = {"access": {
        "command": "show-access-rulebase", "package": "Standard", "layer": "Network",
        "status": "API_ERROR", "complete": False, "error_message": "A rulebase page failed.",
    }}
    payload = {**cp_payload, "source": {**cp_payload["source"], "source_text": json.dumps(source)}}
    review = local_client.post(f"/api/migration/{pair}/design/prepare", json=payload)
    assert review.status_code == 200, review.get_json()
    draft = review.get_json()["draft"]
    assert any("SOURCE_COLLECTION_INCOMPLETE" in row["blockers"] for row in draft["configuration"])
    result = local_client.post(f"/api/migration/{pair}/design/generate", json={
        **payload, "draft_digest": draft["digest"], "selected_groups": [draft["configuration"][0]["key"]],
    })
    assert result.status_code == 409
    excel = local_client.post("/api/extract/excel", json={"source_vendor": "checkpoint", "source": payload["source"]})
    assert excel.status_code == 200 and excel.data.startswith(b"PK")
