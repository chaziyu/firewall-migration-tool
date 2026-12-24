"""Phase 2 NAT Conversion & Policy Reconciliation Tests (Cisco ASA -> FortiGate 7.4.6)."""

from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source
from fwmigrate.conversion.cisco_asa_to_fortigate.design.safety_validation import (
    evaluate_deployment_readiness,
    resolve_safety_fixed_point,
)
from fwmigrate.conversion.cisco_asa_to_fortigate.models import ASAFGMigrationPlan, PlanningStatus, ValidationStatus
from fwmigrate.conversion.cisco_asa_to_fortigate.options import ASAFGMigrationOptions
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.naming import DeterministicNamingRegistry
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.nat import plan_nat
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.objects import plan_network_objects_and_groups
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.policies import plan_policies
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.reconciliation import reconcile_policies_with_nat_and_vpn
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.routes import plan_routes
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.schedules import plan_schedules
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.services import plan_services_and_groups
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.source_scope import resolve_source_scope
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.topology import plan_topology
from fwmigrate.conversion.cisco_asa_to_fortigate.rendering.cli_writer import render_fortigate_cli
from fwmigrate.conversion.cisco_asa_to_fortigate.target.comparison import compare_items_with_target
from fwmigrate.conversion.cisco_asa_to_fortigate.target.requirements import verify_target_requirements
from fwmigrate.conversion.cisco_asa_to_fortigate.target.rule_order import validate_target_rule_ordering
from fwmigrate.conversion.cisco_asa_to_fortigate.target.snapshot import build_target_snapshot


def _base_snap(*, central_nat="enable", extra_objects=()):
    return {
        "version": "7.4.6",
        "vdom_mode": "no-vdom",
        "system_settings": {"root": {"opmode": "nat", "ngfw-mode": "profile-based", "central-nat": central_nat}},
        "present_sections": [
            ("system interface", "root"),
            ("firewall address", "root"),
            ("firewall service custom", "root"),
            ("firewall ippool", "root"),
            ("firewall vip", "root"),
            ("firewall central-snat-map", "root"),
            ("router static", "root"),
            ("firewall policy", "root"),
        ],
        "objects": [
            {"section": "system interface", "vdom": "root", "name": "port1", "values": {"type": "physical", "ip": "0.0.0.0 0.0.0.0", "vdom": "root"}},
            {"section": "system interface", "vdom": "root", "name": "port2", "values": {"type": "physical", "ip": "0.0.0.0 0.0.0.0", "vdom": "root"}},
            *extra_objects,
        ],
    }


def _run_phase2(cfg_text: str, snap_dict=None):
    options = ASAFGMigrationOptions(
        interface_mapping={"inside": "port1", "outside": "port2"},
        authorized_configure_interfaces=("port1", "port2"),
        allow_default_route_egress=True,
    )
    analysis = extract_cisco_asa_source(cfg_text)
    scoped, scope, scope_decs = resolve_source_scope(analysis.config, analysis.derived, options)
    assert scoped is not None
    naming = DeterministicNamingRegistry(options.target_vdom)
    snap = build_target_snapshot(snap_dict if snap_dict is not None else _base_snap())
    req = verify_target_requirements(options, snap, requires_central_nat=True)

    objs = plan_network_objects_and_groups(scoped, naming, options.target_vdom)
    svcs = plan_services_and_groups(scoped, naming, options.target_vdom)
    scheds = plan_schedules(scoped, naming, options)
    topo = plan_topology(scoped, naming, options)
    routes = plan_routes(scoped, analysis.derived, topo, options)
    nat = plan_nat(scoped, analysis.derived, naming, objs, svcs, topo, options)
    pols = plan_policies(scoped, naming, objs, svcs, scheds, topo, routes, options)
    rec = reconcile_policies_with_nat_and_vpn(policies=pols, nat=nat, routes=routes, topology=topo, options=options)

    all_items = (*topo.items, *objs.items, *svcs.items, *scheds.items, *routes.items, *nat.items, *rec.policy_items)
    all_decs = (*scope_decs, *req.decisions, *topo.decisions, *objs.decisions, *svcs.decisions, *routes.decisions, *nat.decisions, *pols.decisions, *rec.decisions)

    compared, cmp_decs = compare_items_with_target(all_items, snap, options)
    ordered, _, ord_decs = validate_target_rule_ordering(compared, snap, options.target_vdom)
    final_items, final_decs = resolve_safety_fixed_point(ordered, (*all_decs, *cmp_decs, *ord_decs))

    plan = ASAFGMigrationPlan(
        target_vdom=options.target_vdom,
        vdom_mode=options.vdom_mode,
        scope=scope,
        items=final_items,
        decisions=final_decs,
        target_requirements=req.to_dict(),
    )
    plan = evaluate_deployment_readiness(plan)
    cand, _ = render_fortigate_cli(plan, mode="candidate")
    dep, _ = render_fortigate_cli(plan, mode="deployable")
    return plan, "\n".join(cand), "\n".join(dep)


def test_central_nat_disabled_on_target_blocks_deployment():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
object network LAN
  subnet 10.1.0.0 255.255.255.0
  nat (inside,outside) dynamic interface
"""
    plan, cand, dep = _run_phase2(cfg, _base_snap(central_nat="disable"))
    assert plan.deployment_ready is False
    assert any(d.code == "CENTRAL_NAT_REQUIRED" for d in plan.decisions)
    assert "set central-nat enable" not in cand
    assert dep == ""


def test_static_pat_same_port_and_different_port():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.10.10.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 203.0.113.1 255.255.255.0
object network WEB_SAME
  host 10.10.10.20
  nat (inside,outside) static 203.0.113.20 service tcp 443 443
object network WEB_DIFF
  host 10.10.10.21
  nat (inside,outside) static 203.0.113.21 service tcp 443 8443
"""
    plan, _, dep = _run_phase2(cfg)
    vips = [i for i in plan.items if i.family == "vip"]
    assert len(vips) == 2
    for vip in vips:
        s = vip.settings_dict()
        assert s["portforward"] == ("enable",)
        assert s["protocol"] == ("tcp",)
    ports = {v.settings_dict()["extip"][0]: (v.settings_dict()["extport"][0], v.settings_dict()["mappedport"][0]) for v in vips}
    assert ports["203.0.113.20"] == ("443", "443")
    assert ports["203.0.113.21"] == ("8443", "443")
    assert plan.deployment_ready is True
    assert "set portforward enable" in dep


def test_three_section_precedence_and_identity_nat_not_hoisted():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
object network REMOTE_VPN
  subnet 10.99.0.0 255.255.0.0
object network LAN_HOST
  host 10.1.0.10
  nat (inside,outside) dynamic interface
object network LAN_SUBNET
  subnet 10.1.0.0 255.255.255.0
nat (inside,outside) source static LAN_SUBNET LAN_SUBNET destination static REMOTE_VPN REMOTE_VPN
nat (inside,outside) after-auto source dynamic LAN_SUBNET interface
"""
    plan, _, _ = _run_phase2(cfg)
    snats = [i for i in plan.items if i.family == "central_snat"]
    # Section 1 identity -> Section 2 object NAT (LAN_HOST) -> Section 3 after-auto dynamic
    assert len(snats) == 3
    assert snats[0].metadata_dict()["nat_kind"] == "identity"
    assert snats[0].settings_dict()["nat"] == ("disable",)
    assert snats[1].metadata_dict()["nat_kind"] == "interface_pat"
    assert snats[2].metadata_dict()["nat_kind"] == "interface_pat"
    assert snats[0].source_order < snats[1].source_order < snats[2].source_order


def test_dynamic_nat_without_pat_requires_manual_and_blocks_overlapping_later_pat():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.0
object network POOL_RANGE
  range 198.51.100.10 198.51.100.20
object network LAN_SUBNET
  subnet 10.1.0.0 255.255.255.0
nat (inside,outside) source dynamic LAN_SUBNET POOL_RANGE
nat (inside,outside) after-auto source dynamic LAN_SUBNET interface
"""
    plan, _, dep = _run_phase2(cfg)
    nat_items = [i for i in plan.items if i.family in {"nat", "central_snat"}]
    assert nat_items[0].planning_status is PlanningStatus.MANUAL_REQUIRED
    assert nat_items[0].validation_status is ValidationStatus.BLOCKED
    # Overlapping later PAT rule must be SEMANTIC_BLOCKED!
    assert nat_items[1].validation_status is ValidationStatus.SEMANTIC_BLOCKED
    assert plan.deployment_ready is False
    assert dep == ""


def test_twice_nat_dual_translation_blocked_fail_closed():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.0
object network REAL_SRC
  subnet 10.1.0.0 255.255.255.0
object network MAP_SRC
  host 198.51.100.50
object network REAL_DST
  host 172.16.5.5
object network MAP_DST
  host 198.51.100.60
nat (inside,outside) source static REAL_SRC MAP_SRC destination static MAP_DST REAL_DST
"""
    plan, _, dep = _run_phase2(cfg)
    assert plan.deployment_ready is False
    assert any(d.code == "UNSUPPORTED_NAT_SEMANTICS" for d in plan.decisions)
    assert dep == ""


def test_vip_and_ippool_overlap_conflict_and_existing_snat_conflict():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 203.0.113.1 255.255.255.0
object network WEB
  host 10.1.0.10
  nat (inside,outside) static 203.0.113.10 unidirectional
object network PAT_POOL_OBJ
  host 203.0.113.10
object network LAN
  subnet 10.1.0.0 255.255.255.0
nat (inside,outside) source dynamic LAN pat-pool PAT_POOL_OBJ
"""
    plan, _, _ = _run_phase2(cfg)
    assert any(d.code == "NAT_PRECEDENCE_CONFLICT" for d in plan.decisions)
    assert plan.deployment_ready is False

    # Existing Central SNAT rule on target blocks new SNAT insertion
    cfg2 = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 203.0.113.1 255.255.255.0
object network LAN
  subnet 10.1.0.0 255.255.255.0
  nat (inside,outside) dynamic interface
"""
    snap_with_snat = _base_snap(
        extra_objects=[
            {"section": "firewall central-snat-map", "vdom": "root", "name": "1", "values": {"srcintf": "port1", "dstintf": "port2", "nat": "enable"}}
        ]
    )
    plan2, _, dep2 = _run_phase2(cfg2, snap_with_snat)
    assert any(d.code == "NAT_PRECEDENCE_CONFLICT" for d in plan2.decisions)
    assert dep2 == ""


def test_public_vip_collision_with_disjoint_private_hosts():
    from types import SimpleNamespace
    from fwmigrate.conversion.cisco_asa_to_fortigate.models import PlanningStatus, ValidationStatus
    from fwmigrate.conversion.cisco_asa_to_fortigate.semantics.address_space import AddressSpace
    from fwmigrate.conversion.cisco_asa_to_fortigate.semantics.nat_overlap import NATMatchDomain, detect_nat_conflicts

    public = AddressSpace.from_host("198.51.100.10")
    any_addr = AddressSpace.any_v4()
    def domain(key, order, private):
        return NATMatchDomain(key, key, "object", order, "inside", "outside",
            AddressSpace.from_host(private), public, any_addr, any_addr, nat_kind="static_nat")
    ready = SimpleNamespace(planning_status=PlanningStatus.SUPPORTED, validation_status=ValidationStatus.VERIFIED)
    _, conflicts = detect_nat_conflicts([domain("a", 1, "10.0.0.1"), domain("b", 2, "10.0.0.2")], {"a":ready, "b":ready})
    assert any(item == "b" and code == "NAT_PRECEDENCE_CONFLICT" for item, code, _ in conflicts)
