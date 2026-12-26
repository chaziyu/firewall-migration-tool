from tests.support.web import generate_migration, generation_payload
import io
import zipfile
from fwmigrate.web import create_app
from pathlib import Path

MIGRATION_FIXTURE = Path(__file__).parents[1] / "fixtures" / "fortigate" / "palo_alto_mvp.conf"
PANOS_TARGET_FIXTURE = Path(__file__).parents[1] / "fixtures" / "palo_alto" / "integrated_firewall.xml"


def _preview(client):
    response = client.post("/api/preview", data={"file": (io.BytesIO(MIGRATION_FIXTURE.read_bytes()), MIGRATION_FIXTURE.name)}, content_type="multipart/form-data")
    assert response.status_code == 200
    return response.get_json()["source_evidence"]


def _target_preview(client):
    response = client.post("/api/preview", data={
        "source_vendor": "palo_alto",
        "file": (io.BytesIO(PANOS_TARGET_FIXTURE.read_bytes()), PANOS_TARGET_FIXTURE.name),
    }, content_type="multipart/form-data")
    assert response.status_code == 200
    return response.get_json()["source_evidence"]


def test_project_save_and_resume_endpoints_are_removed():
    client = create_app({"TESTING": True}).test_client()
    for endpoint in ("/api/migration/project/export", "/api/migration/project/import"):
        assert client.post(endpoint, json={}).status_code == 404


def test_migration_endpoint_rejects_unsupported_pair():
    client = create_app({"TESTING": True}).test_client()
    response = client.post(
        "/api/migration/design/generate",
        data={
            "source_vendor": "cisco_asa",
            "target_vendor": "palo_alto",
            "include_report": "true",
            "file": (io.BytesIO(b"hostname asa\n"), "asa.cfg"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert response.get_json() == {"success": False, "error": "Only fortigate -> palo_alto is supported"}


def test_destination_preview_cannot_feed_conversion():
    client = create_app({"TESTING": True}).test_client()
    source_preview, target_preview = _preview(client), _target_preview(client)
    response = client.post("/api/migration/design/prepare", json={
        "source": source_preview, "target_source": target_preview})
    assert response.status_code == 400
    assert "draft" not in response.get_json()


def test_legacy_automation_endpoint_is_retired():
    client = create_app({"TESTING": True}).test_client()
    for endpoint in ("automation/run", "decisions/approve", "rules/apply", "design/approve"):
        assert client.post(f"/api/migration/{endpoint}", json={}).status_code == 404
    assert client.post("/api/migrate", json={}).status_code == 404


def test_source_only_review_exposes_current_mapping_proposals():
    client = create_app({"TESTING": True}).test_client()
    source_preview = _preview(client)
    payload = client.post("/api/migration/design/prepare", json={"source": source_preview}).get_json()
    assert set(payload) == {"success", "source_digest", "draft"}
    assert not payload["draft"]["destination_verified"]
    assert any(row["source_kind"] == "interface" and row["target_field"] == "target_zone"
               for row in payload["draft"]["decisions"])
    assert not any(row["approved"] for row in payload["draft"]["decisions"])


def test_plan_reports_unselected_mappings_and_blocks_empty_bundle():
    client = create_app({"TESTING": True}).test_client()
    preview_id = _preview(client)
    payload = generation_payload(client, {"source": preview_id}, configuration=False)
    plan = client.post("/api/migration/design/generate", json=payload).get_json()
    assert plan["plan_status"] == "NEEDS_MAPPING"
    assert plan["command_count"] == 0
    assert plan["artifact"]["report"]["unresolved_required_decisions"] > 0
    bundle = client.post("/api/migration/bundle", json={"artifact": plan["artifact"], "source": preview_id})
    assert bundle.status_code == 422


def test_complete_mappings_create_zip_for_same_plan_artifact():
    client = create_app({"TESTING": True}).test_client()
    preview_id = _preview(client)
    mapping = {
        "vdoms": {"root": {"vsys": "vsys1", "virtual_router": "default"}},
        "interfaces": {"root": {
            "lan": {"target_interface": "ethernet1/1", "target_zone": "trust"},
            "wan": {"target_interface": "ethernet1/2", "target_zone": "untrust"},
            "trust": {"target_zone": "trust"},
            "untrust": {"target_zone": "untrust"},
        }},
    }
    plan = generate_migration(client, json={"source": preview_id, "mapping": mapping}).get_json()
    assert plan["command_count"] > 0
    response = client.post("/api/migration/bundle", json={"artifact": plan["artifact"], "source": preview_id})
    assert response.status_code == 200
    with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
        assert set(archive.namelist()) == {"palo_alto_config.set", "source_inventory.xlsx"}
        assert archive.read("palo_alto_config.set").strip()
        assert archive.read("source_inventory.xlsx").startswith(b"PK")
    report = plan["artifact"]["report"]
    decisions = plan["artifact"]["decision_document"]
    assert report["commands"] == plan["command_count"]
    assert decisions["format_version"] == 4
    assert decisions["source_vendor"] == "fortigate"
    root_vsys = next(item for item in decisions["decisions"] if item["source_kind"] == "vdom" and item["target_field"] == "vsys")
    assert root_vsys["value"] == "vsys1"
    assert root_vsys["review_state"] == "CONFIRMED"
    saved_mapping = plan["artifact"]["mapping"]
    assert saved_mapping["vdoms"]["root"] == {"vsys": "vsys1", "virtual_router": "default"}
    assert saved_mapping["interfaces"]["root"]["lan"] == {
        "target_interface": "ethernet1/1", "target_zone": "trust",
    }
    assert saved_mapping["interfaces"]["root"]["wan"] == {
        "target_interface": "ethernet1/2", "target_zone": "untrust",
    }
    assert saved_mapping["zones"]["root"] == {
        "trust": {"target_zone": "trust"},
        "untrust": {"target_zone": "untrust"},
    }


def test_vsys_only_mapping_renders_objects_and_keeps_policy_for_review():
    client = create_app({"TESTING": True}).test_client()
    preview_id = _preview(client)
    plan = generate_migration(client, json={
        "source": preview_id,
        "mapping": {"vdoms": {"root": {"vsys": "vsys1", "virtual_router": "default"}}},
    }).get_json()
    assert plan["plan_status"] == "NEEDS_MAPPING"
    assert plan["command_count"] > 0
    assert plan["counts"]["renderable"] > 0
    policies = [item for item in plan["artifact"]["report"]["items"] if item["source_kind"] == "policy"]
    assert policies and all(not item["renderable"] for item in policies)
    response = client.post("/api/migration/bundle", json={"artifact": plan["artifact"], "source": preview_id})
    assert response.status_code == 200
    with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
        assert set(archive.namelist()) == {"palo_alto_config.set", "source_inventory.xlsx"}
        commands = archive.read("palo_alto_config.set").decode()
    assert "allow-web" not in commands
    assert any(item["source_name"] == "allow-web" and not item["renderable"] for item in plan["artifact"]["report"]["items"])


def test_terraform_endpoints_are_removed():
    client = create_app({"TESTING": True}).test_client()
    for path in (
        "/api/terraform/prepare",
        "/api/terraform/plan",
        "/api/terraform/approve",
        "/api/terraform/apply/stream",
        "/api/terraform/destroy/stream",
        "/api/download/state",
        "/api/download/package",
    ):
        assert client.post(path).status_code == 404


def test_legacy_recommendations_retired_and_source_evidence_preserved():
    client = create_app({"TESTING": True}).test_client()
    fixture = Path(__file__).parents[1] / "fixtures" / "fortigate" / "identity_authentication_full.conf"
    preview = client.post("/api/preview", data={
        "file": (io.BytesIO(fixture.read_bytes() + b'\nconfig firewall address\n edit host-a\n set subnet 192.0.2.10 255.255.255.255\n next\nend\n'), fixture.name),
    }, content_type="multipart/form-data").get_json()["source_evidence"]

    requirements = client.post("/api/migration/design/prepare", json={"source": preview}).get_json()
    assert "recommendations" not in requirements

    plan = generate_migration(client, json={"source": preview, "mapping": {}}).get_json()
    assert "recommendations" not in plan
    assert "recommendations" not in plan["artifact"]["report"]["review"]
    assert plan["artifact"]["report"]["coverage"]["complete"] is False
    assert plan["artifact"]["report"]["coverage"]["outside_scope_count"] > 0
