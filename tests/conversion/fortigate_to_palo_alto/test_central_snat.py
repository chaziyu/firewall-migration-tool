from types import SimpleNamespace

import pytest

from fwmigrate.conversion.fortigate_to_palo_alto.models import (
    PANMigrationPlan, PANMigrationStatus, PlannedSecurityRule, PlannedInterface,
)
from fwmigrate.conversion.fortigate_to_palo_alto.options import PANMigrationOptions
from fwmigrate.conversion.fortigate_to_palo_alto.planning import central_snat
from fwmigrate.conversion.fortigate_to_palo_alto.plan_dependencies import (
    build_plan_dependency_index, expand_plan_dependents, item_key,
)
from fwmigrate.conversion.fortigate_to_palo_alto.rendering.cli_paths import nat_rule
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.nat.central_snat import FGCentralSNAT


def command(key, value, operation="set"):
    return SimpleNamespace(key=key, values=(value,), operation=operation)


def record(path, name=None, line=1, commands=()):
    return SimpleNamespace(source_path=path, object_name=name, start_line_number=line,
                           commands=commands, cli_scope="vdom", vdom="root")


@pytest.fixture
def scenario(monkeypatch):
    # Non-numerical edit order is intentional: CLI order, not ID, controls precedence.
    def row(number, nat):
        return FGCentralSNAT(policy_id=number, vdom="root", status="enable", nat=nat,
            type="ipv4", protocol=0, port_preserve="disable", srcintf=["lan"],
            dstintf=["wan"], orig_addr=["all"], dst_addr=["all"])
    rows = [row(90, "disable"), row(10, "enable")]
    source = FortiGateConfig(nat={"central_snat_rules": rows})
    opts = PANMigrationOptions(vdoms={"root": {"vsys":"vsys1", "virtual_router":"vr1"}},
        interfaces={"root":{"lan":{"target_zone":"trust","target_interface":"ethernet1/1"},
                            "wan":{"target_zone":"untrust","target_interface":"ethernet1/2"}}})
    def interface(name, target, ip):
        return PlannedInterface(source_vdom="root", source_kind="interface", source_object_type="interface",
            source_name=name, target_name=target, target_vsys="vsys1", interface_family="ethernet",
            ipv4_addresses=(ip,), status=PANMigrationStatus.SUPPORTED)
    monkeypatch.setattr(central_snat, "plan_interfaces", lambda *args: (
        interface("lan", "ethernet1/1", "10.0.0.1/24"), interface("wan", "ethernet1/2", "192.0.2.1/24")))
    evidence = [record("system settings", commands=(command("central-nat","enable"), command("ngfw-mode","profile-based"))),
                record("firewall central-snat-map","90",10), record("firewall central-snat-map","10",20)]
    return source, opts, evidence


def test_explicit_mode_and_order_preserved(scenario):
    source, opts, evidence = scenario
    assert central_snat.explicit_central_mode(evidence, "root") == "enable"
    rows = central_snat.plan_central_snat(source, opts, evidence, {"root"}, set())
    assert [r.source_policy_id for r in rows] == [90, 10]
    assert all(r.status is PANMigrationStatus.SUPPORTED for r in rows)
    assert rows[0].no_source_translation and not rows[0].source_interface_address
    assert not any("source-translation" in path for path in nat_rule(rows[0]))
    assert rows[1].source_interface_address
    assert any(path[-4:] == ("dynamic-ip-and-port", "interface-address", "interface", "ethernet1/2")
               for path in nat_rule(rows[1]))
    assert rows[0].source_addresses == ("0.0.0.0/0",)


def test_missing_order_or_unsupported_active_rule_blocks_all(scenario):
    source, opts, evidence = scenario
    for bad in (evidence[:2], [evidence[0], evidence[2], evidence[1]], []):
        rows = central_snat.plan_central_snat(source, opts, bad, {"root"}, set())
        assert all(row.status is PANMigrationStatus.MANUAL_REVIEW for row in rows)
    source.nat.central_snat_rules[1].orig_port = "443"
    rows = central_snat.plan_central_snat(source, opts, evidence, {"root"}, set())
    assert all(row.status is PANMigrationStatus.MANUAL_REVIEW for row in rows)


def test_approval_group_propagates_to_all_rules_and_security_policy(scenario):
    source, opts, evidence = scenario
    rows = central_snat.plan_central_snat(source, opts, evidence, {"root"}, set())
    policy = PlannedSecurityRule(source_kind="policy", source_object_type="security_rule", source_name="Allow",
        source_policy_id=3, source_vdom="root", target_vsys="vsys1", target_name="Allow",
        status=PANMigrationStatus.SUPPORTED)
    plan = PANMigrationPlan(nat_rules=tuple(rows), security_rules=(policy,))
    index = build_plan_dependency_index(plan, None)
    for row in rows:
        assert set(expand_plan_dependents(index, [item_key(row)])) >= {item_key(r) for r in (*rows, policy)}


def test_conflicting_mode_and_vip_inventory_do_not_allow_partial_translation(scenario):
    source, opts, evidence = scenario
    evidence[0].commands += (command("central-nat","disable"),)
    assert central_snat.explicit_central_mode(evidence, "root") is None
    assert all(r.status is PANMigrationStatus.MANUAL_REVIEW
               for r in central_snat.plan_central_snat(source, opts, evidence, {"root"}, set()))
    evidence[0].commands = evidence[0].commands[:-1]
    source.nat.vips = [SimpleNamespace(vdom="root", address_family="ipv6")]
    assert all(r.status is PANMigrationStatus.MANUAL_REVIEW
               for r in central_snat.plan_central_snat(source, opts, evidence, {"root"}, set()))
