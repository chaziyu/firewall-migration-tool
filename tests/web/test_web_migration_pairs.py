from fwmigrate.web import create_app


def test_pair_discovery_lists_only_registered_workflows_with_public_metadata():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    response = client.get("/api/migration/pairs")

    assert response.status_code == 200
    pairs = response.get_json()["pairs"]
    assert [item["pair_id"] for item in pairs] == [
        "checkpoint_to_fortigate",
        "checkpoint_to_palo_alto",
        "cisco_asa_to_fortigate",
        "cisco_asa_to_palo_alto",
        "fortigate_to_palo_alto",
        "palo_alto_to_fortigate",
    ]
    by_id = {item["pair_id"]: item for item in pairs}
    assert all("cli_application" not in item for item in pairs)
    assert all(item["export_available"] for item in pairs)
    assert {item["target_vendor"] for item in pairs} == {"fortigate", "palo_alto"}
    assert {item["pair_id"] for item in pairs if item["destination_aware_available"]} == {
        "fortigate_to_palo_alto",
    }
    assert all(item["supported_target_versions"] for item in pairs)
    assert all(item["coverage_documentation"] for item in pairs)
    assert all(item["mapping_workflow"] and item["destination_comparison"] and item["execution_mode"]
               and item["activation_steps"] for item in pairs)
    assert "Assisted" in by_id["fortigate_to_palo_alto"]["mapping_workflow"]
    reverse = by_id["palo_alto_to_fortigate"]
    assert "Automatic target proposals" in reverse["mapping_workflow"]
    assert all("Offline" in item["execution_mode"] for item in pairs)
    assert by_id["fortigate_to_palo_alto"]["deployment_available"] is False
    assert by_id["checkpoint_to_fortigate"]["supported_target_versions"] == ["7.4.6"]
    assert by_id["checkpoint_to_palo_alto"]["supported_target_versions"] == ["11.1"]
    assert by_id["cisco_asa_to_fortigate"]["supported_target_versions"] == ["7.4.6"]
    assert by_id["cisco_asa_to_palo_alto"]["supported_target_versions"] == ["11.1"]

    routes = {rule.rule for rule in app.url_map.iter_rules()}
    assert not any(path.startswith("/api/migration/") and any(f"_to_{vendor}/" in path for vendor in ("juniper_srx", "checkpoint", "cisco_ftd")) for path in routes)
    assert not any("/fortigate_to_cisco_asa/" in path or "/palo_alto_to_cisco_asa/" in path for path in routes)
    assert any(path.startswith("/api/migration/checkpoint_to_fortigate/") for path in routes)
    assert any(path.startswith("/api/migration/checkpoint_to_palo_alto/") for path in routes)
    assert any(path.startswith("/api/migration/cisco_asa_to_fortigate/") for path in routes)
    assert any(path.startswith("/api/migration/cisco_asa_to_palo_alto/") for path in routes)


def test_pair_discovery_is_stably_ordered():
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()

    first = client.get("/api/migration/pairs").get_json()["pairs"]
    second = client.get("/api/migration/pairs").get_json()["pairs"]

    assert first == second


def test_retired_mapping_transfer_endpoints_are_not_registered():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    routes = {rule.rule for rule in app.url_map.iter_rules()}
    retired_suffixes = ("/decisions/import", "/decisions/export", "/target-intent/import",
                        "/target-intent/export", "/mapping/import")
    assert not any(path.startswith("/api/migration/") and path.endswith(retired_suffixes) for path in routes)
