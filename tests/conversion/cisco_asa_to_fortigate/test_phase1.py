"""Phase 1 tests: Objects, Services, Schedules, Interfaces, Routes, Egress Proof, ACLs, Rendering."""

from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source
from fwmigrate.conversion.cisco_asa_to_fortigate.design.safety_validation import (
    evaluate_deployment_readiness,
    resolve_safety_fixed_point,
)
from fwmigrate.conversion.cisco_asa_to_fortigate.models import ASAFGMigrationPlan, ValidationStatus
from fwmigrate.conversion.cisco_asa_to_fortigate.options import ASAFGMigrationOptions
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.naming import DeterministicNamingRegistry
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.objects import plan_network_objects_and_groups
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.policies import plan_policies
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.routes import plan_routes
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.schedules import plan_schedules
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.services import plan_services_and_groups
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.source_scope import resolve_source_scope
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.topology import plan_topology
from fwmigrate.conversion.cisco_asa_to_fortigate.rendering.cli_writer import render_fortigate_cli
from fwmigrate.conversion.cisco_asa_to_fortigate.target.comparison import compare_items_with_target
from fwmigrate.conversion.cisco_asa_to_fortigate.target.requirements import verify_target_requirements
from fwmigrate.conversion.cisco_asa_to_fortigate.target.snapshot import build_target_snapshot


def _run_phase1(cfg_text: str, options: ASAFGMigrationOptions, snapshot_dict=None):
    analysis = extract_cisco_asa_source(cfg_text)
    scoped, scope, scope_decs = resolve_source_scope(analysis.config, analysis.derived, options)
    assert scoped is not None
    naming = DeterministicNamingRegistry(options.target_vdom, rename_on_conflict=options.rename_on_conflict)
    snap = build_target_snapshot(snapshot_dict)
    req = verify_target_requirements(options, snap, requires_central_nat=False)

    objs = plan_network_objects_and_groups(scoped, naming, options.target_vdom)
    svcs = plan_services_and_groups(scoped, naming, options.target_vdom)
    scheds = plan_schedules(scoped, naming, options)
    topo = plan_topology(scoped, naming, options)
    routes = plan_routes(scoped, analysis.derived, topo, options)
    pols = plan_policies(scoped, naming, objs, svcs, scheds, topo, routes, options)

    all_items = (*topo.items, *objs.items, *svcs.items, *scheds.items, *routes.items, *pols.items)
    all_decs = (*scope_decs, *req.decisions, *topo.decisions, *objs.decisions, *svcs.decisions, *scheds.decisions, *routes.decisions, *pols.decisions)
    compared, cmp_decs = compare_items_with_target(all_items, snap, options)
    final_items, final_decs = resolve_safety_fixed_point(compared, (*all_decs, *cmp_decs))

    plan = ASAFGMigrationPlan(
        target_vdom=options.target_vdom,
        vdom_mode=options.vdom_mode,
        scope=scope,
        items=final_items,
        decisions=final_decs,
        target_requirements=req.to_dict(),
    )
    plan = evaluate_deployment_readiness(plan)
    cand_lines, _ = render_fortigate_cli(plan, mode="candidate")
    dep_lines, _ = render_fortigate_cli(plan, mode="deployable")
    return plan, "\n".join(cand_lines), "\n".join(dep_lines)


def _clean_snap():
    return {
        "version": "7.4.6",
        "vdom_mode": "no-vdom",
        "system_settings": {"root": {"opmode": "nat", "ngfw-mode": "profile-based", "central-nat": "enable"}},
        "present_sections": [
            ("system interface", "root"),
            ("firewall address", "root"),
            ("firewall addrgrp", "root"),
            ("firewall service custom", "root"),
            ("firewall service group", "root"),
            ("firewall schedule recurring", "root"),
            ("router static", "root"),
            ("firewall policy", "root"),
        ],
        "objects": [
            {"section": "system interface", "vdom": "root", "name": "port1", "values": {"type": "physical", "ip": "0.0.0.0 0.0.0.0", "vdom": "root"}},
            {"section": "system interface", "vdom": "root", "name": "port2", "values": {"type": "physical", "ip": "0.0.0.0 0.0.0.0", "vdom": "root"}},
            {"section": "system interface", "vdom": "root", "name": "port3", "values": {"type": "physical", "ip": "0.0.0.0 0.0.0.0", "vdom": "root"}},
        ],
    }


def test_nested_route_prefixes_and_egress_proof():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.0.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 192.0.2.1 255.255.255.248
interface GigabitEthernet0/2
  nameif dmz
  security-level 50
  ip address 172.16.0.1 255.255.255.0
route outside 10.20.0.0 255.255.0.0 192.0.2.2 1
route dmz 10.20.1.0 255.255.255.0 172.16.0.2 1
object network CORP_SUPERNET
  subnet 10.20.0.0 255.255.0.0
object network DMZ_ONLY
  subnet 10.20.1.0 255.255.255.0
access-list INSIDE_IN extended permit tcp any object DMZ_ONLY eq https
access-list INSIDE_IN extended permit tcp any object CORP_SUPERNET eq www
access-group INSIDE_IN in interface inside
"""
    opts = ASAFGMigrationOptions(
        interface_mapping={"inside": "port1", "outside": "port2", "dmz": "port3"},
        authorized_configure_interfaces=("port1", "port2", "port3"),
    )
    plan, cand, dep = _run_phase1(cfg, opts, _clean_snap())
    pols = [i for i in plan.items if i.family == "policy"]
    assert len(pols) == 2
    # Rule 1 -> DMZ_ONLY -> strictly port3
    assert pols[0].settings_dict()["dstintf"] == ("port3",)
    # Rule 2 -> CORP_SUPERNET spans 10.20.1.0/24 (port3) and rest of 10.20.0.0/16 (port2)
    assert set(pols[1].settings_dict()["dstintf"]) == {"port2", "port3"}
    assert plan.deployment_ready is True
    assert "set dstintf \"port3\" \"port2\"" in dep or "set dstintf \"port2\" \"port3\"" in dep


def test_service_port_pairing_no_cross_product():
    cfg = """
object-group service DUAL_PORT
  service-object tcp source eq 1000 destination eq 80
  service-object tcp source eq 2000 destination eq 443
"""
    opts = ASAFGMigrationOptions()
    plan, cand, _ = _run_phase1(cfg, opts, _clean_snap())
    svc_parts = [i for i in plan.items if i.family == "service"]
    svc_grps = [i for i in plan.items if i.family == "service_group"]
    assert len(svc_parts) == 2
    assert len(svc_grps) == 1
    ranges = sorted(p.settings_dict()["tcp-portrange"][0] for p in svc_parts)
    assert ranges == ["443:2000", "80:1000"]


def test_blocked_earlier_deny_semantically_blocks_later_permit():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.0.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 192.0.2.1 255.255.255.248
route outside 0.0.0.0 0.0.0.0 192.0.2.2 1
object network BAD_HOST
  fqdn bad.example.com
access-list INSIDE_IN extended deny ip object MISSING_OBJ any
access-list INSIDE_IN extended permit tcp any host 198.51.100.10 eq https
access-group INSIDE_IN in interface inside
"""
    opts = ASAFGMigrationOptions(
        interface_mapping={"inside": "port1", "outside": "port2"},
        authorized_configure_interfaces=("port1", "port2"),
        allow_default_route_egress=True,
    )
    plan, _, dep = _run_phase1(cfg, opts, _clean_snap())
    pols = [i for i in plan.items if i.family == "policy"]
    assert pols[0].validation_status is ValidationStatus.BLOCKED
    # Later permit overlaps unresolved/unknown deny -> must be SEMANTIC_BLOCKED
    assert pols[1].validation_status is ValidationStatus.SEMANTIC_BLOCKED
    assert plan.deployment_ready is False
    assert dep == ""


def test_unsupported_outbound_and_global_acl_block_ingress():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.0.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 192.0.2.1 255.255.255.248
route outside 198.51.100.0 255.255.255.0 192.0.2.2 1
access-list INSIDE_IN extended permit tcp any 198.51.100.0 255.255.255.0 eq https
access-list OUTSIDE_OUT extended deny ip any host 198.51.100.5
access-group INSIDE_IN in interface inside
access-group OUTSIDE_OUT out interface outside
"""
    opts = ASAFGMigrationOptions(
        interface_mapping={"inside": "port1", "outside": "port2"},
        authorized_configure_interfaces=("port1", "port2"),
    )
    plan, _, dep = _run_phase1(cfg, opts, _clean_snap())
    pols = [i for i in plan.items if i.family == "policy"]
    assert pols[0].validation_status is ValidationStatus.BLOCKED
    assert "outbound ACL" in pols[0].reasons[0]
    assert dep == ""


def test_shutdown_and_vlan_subinterface_and_schedule():
    cfg = """
interface GigabitEthernet0/0
  nameif trunk_parent
  no shutdown
interface GigabitEthernet0/0.10
  vlan 10
  nameif corp_vlan10
  security-level 80
  ip address 10.10.10.1 255.255.255.0
  shutdown
time-range WORK_HOURS
  periodic weekdays 08:00 to 18:00
"""
    opts = ASAFGMigrationOptions(
        interface_mapping={"GigabitEthernet0/0": "port1"},
        authorized_configure_interfaces=("port1",),
        timezone_confirmed=True,
    )
    plan, cand, dep = _run_phase1(cfg, opts, _clean_snap())
    sub = next(i for i in plan.items if i.target_name == "port1.10")
    assert sub.settings_dict()["vlanid"] == ("10",)
    assert sub.settings_dict()["status"] == ("down",)
    sched = next(i for i in plan.items if i.family == "schedule")
    assert sched.section == "firewall schedule recurring"
    assert sched.settings_dict()["start"] == ("08:00",)
    assert sched.settings_dict()["end"] == ("18:00",)
    assert plan.deployment_ready is True
