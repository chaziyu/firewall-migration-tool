from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_nat import add_lina_nat
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_objects import add_lina_objects
from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views


def test_archived_nat_sections_and_destination_direction():
    config = map_deployment([], "1", "2")
    text = (
        "nat (inside,outside) 5 source dynamic LOCAL interface\n"
        "object network SERVER\n"
        " host 192.0.2.10\n"
        " nat (inside,outside) static PUBLIC\n"
        "nat (outside,inside) after-auto 3 source static any any destination static PUBLIC SERVER\n"
    )
    assert add_lina_nat(config, text, "config") == 3
    policy = config.nat_policies[0]
    assert policy.manual_rules_before_auto[0].translated_source.name == "interface"
    assert policy.manual_rules_before_auto[0].position == 5
    assert policy.auto_rules[0].owning_network.name == "SERVER"
    assert policy.auto_rules[0].translated_network.name == "PUBLIC"
    rule = policy.manual_rules_after_auto[0]
    assert rule.original_destination.name == "PUBLIC"
    assert rule.translated_destination.name == "SERVER"
    assert rule.source_plane == "fmc-backup-lina"
    assert rule.source_attributes["backup_source_verified"] is False
    assert config.source_metadata["coverage"]["nat"]["status"] == "PARTIAL"


def test_complex_or_unscoped_nat_is_not_misrepresented():
    config = map_deployment([], "1", "2")
    text = (
        "nat (inside,outside) source dynamic LOCAL pat-pool POOL\n"
        "nat (inside,outside) source static LOCAL MAPPED service S1 S2\n"
        "nat (inside,outside) source static LOCAL MAPPED description secret-marker\n"
        "interface GigabitEthernet0/0\n"
        " nat (inside,outside) static MAPPED\n"
    )
    assert add_lina_nat(config, text, "config") == 1
    assert config.source_metadata["lina_nat_evidence"]["unmapped"] == 3
    assert "secret-marker" not in config.model_dump_json()


def test_nat_names_resolve_only_in_selected_lina_namespace():
    config = map_deployment([], "1", "2")
    text = ("object network LOCAL\n host 192.0.2.1\n"
            "nat (inside,outside) source static LOCAL MISSING\n")
    add_lina_objects(config, text, "synthetic")
    add_lina_nat(config, text, "synthetic")
    derived = build_ftd_derived_views(config)
    assert any(row["field"] == "original_source" and row["target_id"] == "lina:network:LOCAL"
               for row in derived.resolved_references)
    assert any(row.field == "translated_source" and row.reference == "MISSING"
               for row in derived.unresolved_references)


def test_symmetric_service_nat_rule_maps_service_operands():
    config = map_deployment([], "1", "2")
    text = (
        "nat (Untrust,DMZ) source static any any "
        "destination static H_PUB H_PRIV service SVC_HTTPS SVC_HTTPS\n"
    )
    assert add_lina_nat(config, text, "config") == 1
    assert config.source_metadata["lina_nat_evidence"].get("unmapped", 0) == 0
    rule = config.nat_policies[0].manual_rules_before_auto[0]
    assert rule.original_destination.name == "H_PUB"
    assert rule.translated_destination.name == "H_PRIV"
    assert rule.original_destination_service.name == "SVC_HTTPS"
    assert rule.translated_destination_service.name == "SVC_HTTPS"
