import json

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
