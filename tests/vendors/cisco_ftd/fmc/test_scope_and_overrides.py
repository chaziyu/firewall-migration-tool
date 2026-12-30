import json

from fwmigrate.vendors.cisco_ftd.fmc.resolution.device_scope import _record_scope_values, resolve_device_scopes
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDConfig, CiscoFTDInterfaceSource
from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source


def _domain_bundle() -> dict:
    return {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "fmc_version": "7.6.0",
        "domain": {"id": "dom-1", "name": "Global"},
        "scope": {"type": "domain", "domain_id": "dom-1", "device_ids": ["dev-1", "dev-2", "dev-3"]},
        "devices": [
            {
                "id": "dev-1",
                "name": "FTD-HA-1",
                "type": "Device",
                "model": "FPR-2110",
                "resources": {
                    "ftd_interfaces": [{"id": "if-1", "name": "GigabitEthernet0/0"}],
                    "ipv4_static_routes": [{"id": "rt-1", "name": "Default", "gatewayAddress": "192.0.2.1"}],
                },
            },
            {
                "id": "dev-2",
                "name": "FTD-HA-2",
                "type": "Device",
                "model": "FPR-2110",
                "resources": {},
            },
            {
                "id": "dev-3",
                "name": "FTD-CLUSTER-1",
                "type": "Device",
                "model": "FPR-4110",
                "resources": {},
            },
        ],
        "objects": {
            "ha_pairs": [
                {"id": "ha-1", "name": "HA-PAIR", "primary": {"id": "dev-1"}, "secondary": {"id": "dev-2"}}
            ],
            "clusters": [
                {"id": "cl-1", "name": "CLUSTER-1", "masterDevice": {"id": "dev-3"}, "slaveDevices": []}
            ],
            "policy_assignments": [
                {
                    "id": "pa-1",
                    "policy": {"id": "acp-child", "type": "AccessPolicy"},
                    "targets": [{"id": "ha-1", "type": "DeviceHAPair"}],
                },
                {
                    "id": "pa-2",
                    "policy": {"id": "nat-1", "type": "FTDNatPolicy"},
                    "targets": [{"id": "ha-1", "type": "DeviceHAPair"}],
                },
                {
                    "id": "pa-3",
                    "policy": {"id": "acp-cluster", "type": "AccessPolicy"},
                    "targets": [{"id": "cl-1", "type": "DeviceCluster"}],
                },
            ],
        },
        "access_policies": [
            {
                "id": "acp-child",
                "name": "Child-ACP",
                "basePolicy": {"id": "acp-parent", "name": "Parent-ACP"},
                "rules": [
                    {
                        "id": "r-1",
                        "name": "Inspect-Web",
                        "action": "ALLOW",
                        "ipsPolicy": {"id": "ips-1", "name": "Balanced"},
                    }
                ],
            },
            {"id": "acp-parent", "name": "Parent-ACP", "rules": []},
            {"id": "acp-cluster", "name": "Cluster-ACP", "rules": []},
            {"id": "acp-unused", "name": "Unused-ACP", "rules": []},
        ],
        "nat_policies": [
            {"id": "nat-1", "name": "HA-NAT"},
            {"id": "nat-unused", "name": "Unused-NAT"},
        ],
        "collection": {"status": "SUCCESS", "parts": []},
    }


def test_device_scope_resolves_ha_cluster_inheritance_and_retains_source_inventory():
    result = extract_cisco_ftd_source(json.dumps(_domain_bundle()))
    scope = result.derived.device_scope
    assert scope is not None
    assert scope.scope_type == "domain"

    # Full source inventory is preserved untouched.
    assert len(result.config.access_control_policies) == 4
    assert len(result.config.nat_policies) == 2

    # HA members receive HA-assigned ACP + inherited parent ACP + NAT + referenced IPS policy.
    for dev_id in ("dev-1", "dev-2"):
        view = scope.devices[dev_id]
        assert view.applicability_status == "applicable"
        assert view.ha_pair_ids == ("ha-1",)
        assert view.applicable_access_policy_ids == ("acp-child", "acp-parent")
        assert view.applicable_nat_policy_ids == ("nat-1",)
        assert view.referenced_policy_ids == ("ips-1",)

    assert scope.devices["dev-1"].device_interface_ids == ("if-1",)
    assert scope.devices["dev-1"].device_route_ids == ("rt-1",)

    # Cluster member receives cluster-assigned ACP only.
    cl_view = scope.devices["dev-3"]
    assert cl_view.cluster_ids == ("cl-1",)
    assert cl_view.applicable_access_policy_ids == ("acp-cluster",)
    assert cl_view.applicable_nat_policy_ids == ()

    # Unassigned resources are retained in source inventory and flagged separately.
    assert scope.unassigned_access_policy_ids == ("acp-unused",)
    assert scope.unassigned_nat_policy_ids == ("nat-unused",)


def test_device_scope_reads_typed_record_ownership_when_legacy_fields_are_absent():
    interface = CiscoFTDInterfaceSource(
        name="GigabitEthernet0/0",
        source_id="if-typed",
        source_plane="fmc-rest",
        source_attributes={
            "source_provenance": {
                "scope": {"ownership": "device", "device_id": "dev-typed"}
            }
        },
    )
    config = CiscoFTDConfig(
        source_plane="fmc-rest-bundle",
        source_interfaces=[interface],
    )

    scope = resolve_device_scopes(config)
    assert scope.devices["dev-typed"].device_interface_ids == ("if-typed",)


def test_explicit_global_scope_does_not_fall_back_to_legacy_domain_field():
    record = CiscoFTDInterfaceSource(
        name="Global interface",
        source_plane="fmc-rest",
        domain_id="legacy-domain",
        source_attributes={
            "source_provenance": {"scope": {"ownership": "global"}}
        },
    )

    assert _record_scope_values(record) == (None, None)


def test_unverified_assignments_mark_applicability_unknown():
    bundle = _domain_bundle()
    bundle["objects"]["policy_assignments"] = [
        {"id": "pa-bad", "policy": {"id": "acp-child", "type": "AccessPolicy"}, "targets": [{"id": "missing-target"}]}
    ]

    result = extract_cisco_ftd_source(json.dumps(bundle))
    scope = result.derived.device_scope
    assert scope is not None
    assert len(scope.unverified_assignments) == 1
    assert scope.unverified_assignments[0]["reason"] == "unknown_target"
    assert scope.devices["dev-1"].applicability_status == "unknown"
    assert "unverified_policy_assignments" in scope.devices["dev-1"].unverified_reasons




def _override_bundle(*, incomplete_part: bool = False) -> dict:
    parts = [
        {
            "name": "network_address_overrides",
            "status": "FAILED" if incomplete_part else "SUCCESS",
            "complete": not incomplete_part,
            "count": 0 if incomplete_part else 2,
        }
    ]
    return {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "devices": [
            {"id": "dev-1", "name": "FTD-1", "resources": {}},
            {"id": "dev-2", "name": "FTD-2", "resources": {}},
        ],
        "objects": {
            "networkaddresses": [
                {
                    "id": "net-1",
                    "name": "Corp-Net",
                    "type": "Network",
                    "value": "10.0.0.0/24",
                    "overridable": True,
                }
            ],
            "network_address_overrides": [] if incomplete_part else [
                {
                    "id": "ovr-dom",
                    "type": "Network",
                    "value": "10.10.0.0/24",
                    "overrides": {
                        "parent": {"id": "net-1", "name": "Corp-Net"},
                        "target": {"id": "dom-1", "name": "Global", "type": "Domain"},
                    },
                },
                {
                    "id": "ovr-dev",
                    "type": "Network",
                    "value": "10.20.0.0/24",
                    "overrides": {
                        "parent": {"id": "net-1", "name": "Corp-Net"},
                        "target": {"id": "dev-1", "name": "FTD-1", "type": "Device"},
                    },
                },
            ],
        },
        "collection": {"status": "PARTIAL" if incomplete_part else "SUCCESS", "parts": parts},
    }


def test_object_override_precedence_preserves_base_domain_device_and_effective():
    result = extract_cisco_ftd_source(json.dumps(_override_bundle()))
    overrides = result.derived.object_overrides
    assert overrides is not None
    assert overrides.overrides_collection_complete is True

    resolved = overrides.objects["net-1"]
    assert resolved.base_value == "10.0.0.0/24"
    assert len(resolved.domain_overrides) == 1
    assert len(resolved.device_overrides) == 1

    # dev-1 has device override -> 10.20.0.0/24 (precedence: device > domain > base)
    eff_dev1 = resolved.effective_by_device["dev-1"]
    assert eff_dev1.base_value == "10.0.0.0/24"
    assert eff_dev1.domain_override_value == "10.10.0.0/24"
    assert eff_dev1.device_override_value == "10.20.0.0/24"
    assert eff_dev1.effective_value == "10.20.0.0/24"
    assert eff_dev1.status == "device_override"

    # dev-2 has no device override -> falls back to domain override 10.10.0.0/24
    eff_dev2 = resolved.effective_by_device["dev-2"]
    assert eff_dev2.domain_override_value == "10.10.0.0/24"
    assert eff_dev2.device_override_value is None
    assert eff_dev2.effective_value == "10.10.0.0/24"
    assert eff_dev2.status == "domain_override"


def test_incomplete_override_evidence_does_not_assume_base_is_effective():
    result = extract_cisco_ftd_source(json.dumps(_override_bundle(incomplete_part=True)))
    overrides = result.derived.object_overrides
    assert overrides is not None
    assert overrides.overrides_collection_complete is False

    resolved = overrides.objects["net-1"]
    assert resolved.base_value == "10.0.0.0/24"
    eff_dev1 = resolved.effective_by_device["dev-1"]
    assert eff_dev1.status == "incomplete_override_evidence"
    assert eff_dev1.effective_value is None
    assert "override_collection_incomplete" in eff_dev1.evidence


def test_override_parent_name_fallback_is_limited_to_matching_owner_scope():
    bundle = _override_bundle()
    bundle["objects"]["networkaddresses"] = [
        {
            "id": "net-a",
            "name": "Shared-Net",
            "type": "Network",
            "value": "10.1.0.0/24",
            "metadata": {"domain": {"id": "dom-a", "name": "Domain A"}},
        },
        {
            "id": "net-b",
            "name": "Shared-Net",
            "type": "Network",
            "value": "10.2.0.0/24",
            "metadata": {"domain": {"id": "dom-b", "name": "Domain B"}},
        },
    ]
    bundle["objects"]["network_address_overrides"] = [
        {
            "id": "ovr-a",
            "type": "Network",
            "value": "10.3.0.0/24",
            "metadata": {"domain": {"id": "dom-a", "name": "Domain A"}},
            "overrides": {
                "parent": {"name": "Shared-Net"},
                "target": {"id": "dom-a", "name": "Domain A", "type": "Domain"},
            },
        }
    ]

    result = extract_cisco_ftd_source(json.dumps(bundle))
    overrides = result.derived.object_overrides
    assert overrides is not None
    assert len(overrides.objects["net-a"].domain_overrides) == 1
    assert overrides.objects["net-b"].domain_overrides == ()
    assert overrides.unlinked_overrides == ()


def test_explicit_override_parent_id_preserves_cross_domain_hierarchy():
    bundle = _override_bundle()
    bundle["objects"]["networkaddresses"] = [
        {
            "id": "shared-parent",
            "name": "Global Shared Net",
            "type": "Network",
            "value": "10.0.0.0/24",
            "metadata": {"domain": {"id": "global-domain", "name": "Global"}},
        }
    ]
    bundle["objects"]["network_address_overrides"] = [
        {
            "id": "child-override",
            "type": "Network",
            "value": "10.9.0.0/24",
            "metadata": {"domain": {"id": "dom-child", "name": "Child"}},
            "overrides": {
                "parent": {"id": "shared-parent", "name": "Global Shared Net"},
                "target": {"id": "dom-child", "name": "Child", "type": "Domain"},
            },
        }
    ]

    result = extract_cisco_ftd_source(json.dumps(bundle))
    overrides = result.derived.object_overrides
    assert overrides is not None
    assert overrides.objects["shared-parent"].domain_overrides == (
        {"target_id": "dom-child", "target_name": "Child", "value": "10.9.0.0/24"},
    )
    assert overrides.unlinked_overrides == ()


def test_ambiguous_override_parent_name_is_reported_without_guessing():
    bundle = _override_bundle()
    bundle["objects"]["networkaddresses"] = [
        {"id": "net-a", "name": "Shared-Net", "type": "Network", "value": "10.1.0.0/24"},
        {"id": "net-b", "name": "Shared-Net", "type": "Network", "value": "10.2.0.0/24"},
    ]
    bundle["objects"]["network_address_overrides"] = [
        {
            "id": "ovr-ambiguous",
            "type": "Network",
            "value": "10.3.0.0/24",
            "overrides": {
                "parent": {"name": "Shared-Net"},
                "target": {"id": "dom-1", "name": "Global", "type": "Domain"},
            },
        }
    ]

    result = extract_cisco_ftd_source(json.dumps(bundle))
    overrides = result.derived.object_overrides
    assert overrides is not None
    assert overrides.objects["net-a"].domain_overrides == ()
    assert overrides.objects["net-b"].domain_overrides == ()
    assert overrides.unlinked_overrides == (
        {
            "override_id": "ovr-ambiguous",
            "parent_id": None,
            "parent_name": "Shared-Net",
            "reason": "parent_object_ambiguous",
        },
    )
