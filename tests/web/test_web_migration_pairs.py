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
        "cisco_asa_to_cisco_ftd",
        "cisco_asa_to_fortigate",
        "cisco_asa_to_palo_alto",
        "fortigate_to_checkpoint",
        "fortigate_to_cisco_asa",
        "fortigate_to_juniper_srx",
        "fortigate_to_palo_alto",
        "palo_alto_to_checkpoint",
        "palo_alto_to_cisco_asa",
        "palo_alto_to_cisco_ftd",
        "palo_alto_to_fortigate",
        "palo_alto_to_juniper_srx",
    ]
    by_id = {item["pair_id"]: item for item in pairs}
    assert all("cli_application" not in item for item in pairs)
    assert all(item["export_available"] for item in pairs)
    assert all(item["destination_aware_available"] for item in pairs)
    panos_srx = by_id["palo_alto_to_juniper_srx"]
    assert panos_srx["destination_aware_available"] is True
    assert panos_srx["deployment_available"] is False
    assert all(item["supported_target_versions"] for item in pairs)
    assert all(item["coverage_documentation"] for item in pairs)
    assert all(item["mapping_workflow"] and item["destination_comparison"] and item["execution_mode"]
               and item["activation_steps"] for item in pairs)
    assert "Assisted" in by_id["fortigate_to_palo_alto"]["mapping_workflow"]
    reverse = by_id["palo_alto_to_fortigate"]
    assert "Automatic target proposals" in reverse["mapping_workflow"]
    assert "New target" in by_id["fortigate_to_checkpoint"]["mapping_workflow"]
    assert "without a target upload" in by_id["fortigate_to_checkpoint"]["mapping_workflow"]
    assert "Manual" in by_id["fortigate_to_cisco_asa"]["mapping_workflow"]
    assert "New-device interface and zone proposals" in by_id["fortigate_to_juniper_srx"]["mapping_workflow"]
    assert "engineer review" in by_id["fortigate_to_juniper_srx"]["mapping_workflow"]
    assert "Hardware fit remains unverified" in by_id["fortigate_to_juniper_srx"]["mapping_workflow"]
    assert all("Offline" in item["execution_mode"] for item in pairs)
    assert by_id["fortigate_to_checkpoint"]["deployment_available"] is False
    assert by_id["fortigate_to_checkpoint"]["supported_formats"] == ["json"]
    assert by_id["fortigate_to_cisco_asa"]["deployment_available"] is False
    assert by_id["fortigate_to_juniper_srx"]["supported_formats"] == ["set"]
    assert by_id["fortigate_to_palo_alto"]["deployment_available"] is False
    assert by_id["palo_alto_to_checkpoint"]["deployment_available"] is False
    assert by_id["checkpoint_to_fortigate"]["supported_target_versions"] == ["7.4.6"]
    assert by_id["checkpoint_to_palo_alto"]["supported_target_versions"] == ["11.1"]
    assert by_id["cisco_asa_to_cisco_ftd"]["supported_target_versions"] == ["FMC REST API 7.7.0"]
    assert by_id["cisco_asa_to_fortigate"]["supported_target_versions"] == ["7.4.6"]
    assert by_id["cisco_asa_to_palo_alto"]["supported_target_versions"] == ["11.1"]

    routes = {rule.rule for rule in app.url_map.iter_rules()}
    assert any(path.startswith(by_id["fortigate_to_checkpoint"]["api_prefix"] + "/") for path in routes)
    assert any(path.startswith(by_id["fortigate_to_juniper_srx"]["api_prefix"] + "/") for path in routes)
    assert any(path.startswith("/api/migration/palo_alto_to_checkpoint/") for path in routes)
    assert any(path.startswith("/api/migration/checkpoint_to_fortigate/") for path in routes)
    assert any(path.startswith("/api/migration/checkpoint_to_palo_alto/") for path in routes)
    assert any(path.startswith("/api/migration/cisco_asa_to_cisco_ftd/") for path in routes)
    assert any(path.startswith("/api/migration/cisco_asa_to_fortigate/") for path in routes)
    assert any(path.startswith("/api/migration/cisco_asa_to_palo_alto/") for path in routes)


def test_pair_discovery_is_stably_ordered():
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()

    first = client.get("/api/migration/pairs").get_json()["pairs"]
    second = client.get("/api/migration/pairs").get_json()["pairs"]

    assert first == second
