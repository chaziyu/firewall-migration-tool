"""Mapping edits are reviewed and approved only through the deterministic draft."""
import pytest

from tests.web.migration_design_fixtures import setup

SOURCE = """config system interface
    edit "port1"
        set type physical
        set ip 192.0.2.1 255.255.255.0
    next
    edit "port2"
        set type physical
        set ip 198.51.100.1 255.255.255.0
    next
end
config firewall address
    edit "net"
        set subnet 192.0.2.0 255.255.255.0
    next
end
"""
PREPARE = "/api/migration/design/prepare"
GENERATE = "/api/migration/design/generate"


def _review():
    client, payload = setup(None, source=SOURCE)
    payload.update(workflow_mode="OFFLINE_EXPORT", workspace_review=True, compact_review=True)
    response = client.post(PREPARE, json=payload)
    assert response.status_code == 200, response.get_json()
    draft = response.get_json()["draft"]
    rows = [row for row in draft["decisions"] if row["target_field"] == "target_interface"]
    assert len(rows) == 2
    return client, payload, draft, rows


def _selected(draft):
    return [row["decision_key"] for row in draft["decisions"] if row["status"] == "READY"] + [
        row["group_key"] for row in draft["configuration"] if row["status"] == "READY"]


def test_old_mapping_confirmation_and_requirements_routes_are_removed():
    client, payload, _, _ = _review()
    for path in ("/api/migration/interfaces/confirm", "/api/migration/requirements"):
        assert client.post(path, json=payload).status_code == 404


def test_mapping_swap_is_reviewed_atomically_and_has_engineer_provenance():
    client, payload, draft, rows = _review()
    overrides = {rows[0]["decision_key"]: "ethernet1/2", rows[1]["decision_key"]: "ethernet1/1"}
    edited = {**payload, "draft_overrides": overrides}
    response = client.post(PREPARE, json=edited)
    assert response.status_code == 200, response.get_json()
    current = response.get_json()["draft"]
    assert current["digest"] != draft["digest"]
    assert all(row["proposed_value"] == overrides[row["decision_key"]] and row["status"] == "READY"
               for row in current["decisions"] if row["decision_key"] in overrides)
    assert client.post(GENERATE, json={**edited, "draft_digest": draft["digest"],
        "selected_groups": _selected(draft)}).status_code == 409
    response = client.post(GENERATE, json={**edited, "draft_digest": current["digest"],
        "selected_groups": _selected(current)})
    assert response.status_code == 200, response.get_json()
    confirmed = [row for row in response.get_json()["artifact"]["decision_document"]["decisions"]
                 if row["key"] in overrides]
    assert len(confirmed) == 2
    assert all(row["value"] == overrides[row["key"]] and row["review_state"] == "CONFIRMED"
               and row["evidence_source"] == "ENGINEER" for row in confirmed)


def test_conflicting_interface_mapping_cannot_be_approved():
    client, payload, original, rows = _review()
    edited = {**payload, "draft_overrides": {row["decision_key"]: "ethernet1/1" for row in rows}}
    response = client.post(PREPARE, json=edited)
    assert response.status_code == 200, response.get_json()
    draft = response.get_json()["draft"]
    conflicts = [row for row in draft["decisions"] if row["decision_key"] in edited["draft_overrides"]]
    assert all(row["status"] != "READY" for row in conflicts)
    assert client.post(GENERATE, json={**edited, "draft_digest": draft["digest"],
        "selected_groups": [row["decision_key"] for row in conflicts]}).status_code == 409
    assert client.post(PREPARE, json=payload).get_json()["draft"] == original


@pytest.mark.parametrize("override", [{"unknown": "ethernet1/1"}, None])
def test_invalid_mapping_overrides_cannot_change_authoritative_review(override):
    client, payload, original, rows = _review()
    if override is None:
        override = {rows[0]["decision_key"]: " "}
    response = client.post(PREPARE, json={**payload, "draft_overrides": override})
    assert response.status_code == 400, response.get_json()
    assert client.post(PREPARE, json=payload).get_json()["draft"] == original
