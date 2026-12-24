"""Phase 3 Site-to-Site IPsec VPN Tests (Cisco ASA -> FortiGate 7.4.6)."""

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
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.vpn import plan_vpn
from fwmigrate.conversion.cisco_asa_to_fortigate.rendering.cli_writer import render_fortigate_cli
from fwmigrate.conversion.cisco_asa_to_fortigate.target.comparison import compare_items_with_target
from fwmigrate.conversion.cisco_asa_to_fortigate.target.requirements import verify_target_requirements
from fwmigrate.conversion.cisco_asa_to_fortigate.target.snapshot import build_target_snapshot


def _vpn_snap():
    return {
        "version": "7.4.6",
        "vdom_mode": "no-vdom",
        "system_settings": {"root": {"opmode": "nat", "ngfw-mode": "profile-based", "central-nat": "enable"}},
        "present_sections": [
            ("system interface", "root"),
            ("firewall address", "root"),
            ("firewall service custom", "root"),
            ("firewall central-snat-map", "root"),
            ("router static", "root"),
            ("firewall policy", "root"),
            ("vpn ipsec phase1-interface", "root"),
            ("vpn ipsec phase2-interface", "root"),
        ],
        "objects": [
            {"section": "system interface", "vdom": "root", "name": "port1", "values": {"type": "physical", "ip": "0.0.0.0 0.0.0.0", "vdom": "root"}},
            {"section": "system interface", "vdom": "root", "name": "port2", "values": {"type": "physical", "ip": "0.0.0.0 0.0.0.0", "vdom": "root"}},
        ],
    }


def _run_vpn(cfg_text: str):
    options = ASAFGMigrationOptions(
        interface_mapping={"inside": "port1", "outside": "port2"},
        authorized_configure_interfaces=("port1", "port2"),
        allow_default_route_egress=True,
    )
    analysis = extract_cisco_asa_source(cfg_text)
    scoped, scope, scope_decs = resolve_source_scope(analysis.config, analysis.derived, options)
    assert scoped is not None
    naming = DeterministicNamingRegistry(options.target_vdom)
    snap = build_target_snapshot(_vpn_snap())
    req = verify_target_requirements(options, snap, requires_central_nat=True)

    objs = plan_network_objects_and_groups(scoped, naming, options.target_vdom)
    svcs = plan_services_and_groups(scoped, naming, options.target_vdom)
    scheds = plan_schedules(scoped, naming, options)
    topo = plan_topology(scoped, naming, options)
    routes = plan_routes(scoped, analysis.derived, topo, options)
    nat = plan_nat(scoped, analysis.derived, naming, objs, svcs, topo, options)
    vpn = plan_vpn(scoped, analysis.derived, naming, objs, svcs, topo, routes, options)
    pols = plan_policies(
        scoped,
        naming,
        objs,
        svcs,
        scheds,
        topo,
        routes,
        options,
        vpn_spaces=tuple(vpn.vpn_spaces),
    )
    rec = reconcile_policies_with_nat_and_vpn(
        policies=pols,
        nat=nat,
        routes=routes,
        topology=topo,
        vpn_spaces=tuple(vpn.vpn_spaces),
        vpn_item_ids_by_space=tuple(vpn.vpn_item_ids_by_space),
        options=options,
    )

    all_items = (*topo.items, *objs.items, *svcs.items, *scheds.items, *routes.items, *nat.items, *vpn.items, *rec.policy_items)
    all_decs = (*scope_decs, *req.decisions, *topo.decisions, *objs.decisions, *svcs.decisions, *routes.decisions, *nat.decisions, *vpn.decisions, *pols.decisions, *rec.decisions)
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
    cand, _ = render_fortigate_cli(plan, mode="candidate")
    dep, _ = render_fortigate_cli(plan, mode="deployable")
    return plan, vpn, "\n".join(cand), "\n".join(dep)


def test_ikev1_site_to_site_psk_redaction_and_tunnel_routing_reconciliation():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.10.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1
object network LOC_NET
  subnet 10.10.0.0 255.255.255.0
object network REM_NET
  subnet 10.20.0.0 255.255.255.0
access-list CRYPTO_S2S extended permit ip object LOC_NET object REM_NET
access-list INSIDE_IN extended permit ip object LOC_NET object REM_NET
access-group INSIDE_IN in interface inside
nat (inside,outside) source static LOC_NET LOC_NET destination static REM_NET REM_NET
crypto ikev1 policy 10
  authentication pre-share
  encryption aes-256
  hash sha256
  group 14
  lifetime 86400
crypto ipsec ikev1 transform-set TS_AES256 esp-aes-256 esp-sha256-hmac
crypto map OUTSIDE_MAP 10 match address CRYPTO_S2S
crypto map OUTSIDE_MAP 10 set peer 203.0.113.50
crypto map OUTSIDE_MAP 10 set ikev1 transform-set TS_AES256
crypto map OUTSIDE_MAP interface outside
tunnel-group 203.0.113.50 type ipsec-l2l
tunnel-group 203.0.113.50 ipsec-attributes
  ikev1 pre-shared-key SuperSecretPSK123!
"""
    plan, vpn, cand, dep = _run_vpn(cfg)
    # Secret boundary: raw PSK must NEVER appear in candidate or deployable CLI
    assert "SuperSecretPSK123!" not in cand
    assert "SuperSecretPSK123!" not in dep
    assert "MANUAL_PSK_REQUIRED" in {d.code for d in plan.decisions}
    # Deployable CLI blocked due to missing secret
    assert plan.deployment_ready is False
    assert dep == ""

    # Check tunnel route + blackhole leakage protection
    routes = [i for i in plan.items if i.family == "static_route"]
    assert any(r.settings_dict().get("blackhole") == ("enable",) for r in routes)
    tun_name = next(i.target_name for i in plan.items if i.section == "vpn ipsec phase1-interface")
    assert any(r.settings_dict().get("device") == (tun_name,) and r.settings_dict().get("dst") == ("10.20.0.0", "255.255.255.0") for r in routes)

    # Policy reconciliation routes INSIDE_IN traffic to tunnel interface instead of port2
    ingress_pol = next(i for i in plan.items if i.family == "policy" and "INSIDE_IN" in i.source_references[0])
    assert ingress_pol.settings_dict()["dstintf"] == (tun_name,)
    # And because phase1 is blocked on missing PSK, dependent ingress policy / phase2 must be DEPENDENCY_BLOCKED or SEMANTIC_BLOCKED
    assert ingress_pol.validation_status in {ValidationStatus.DEPENDENCY_BLOCKED, ValidationStatus.SEMANTIC_BLOCKED}


def test_overlapping_remote_vpn_selectors_and_no_sysopt_and_remote_access():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.10.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
no sysopt connection permit-vpn
object network LOC_NET
  subnet 10.10.0.0 255.255.255.0
object network REM_A
  subnet 172.16.0.0 255.255.0.0
object network REM_B
  subnet 172.16.1.0 255.255.255.0
access-list CRYPTO_1 extended permit ip object LOC_NET object REM_A
access-list CRYPTO_2 extended permit ip object LOC_NET object REM_B
crypto ikev1 policy 10
  authentication pre-share
  encryption aes
  hash sha
  group 2
crypto ipsec ikev1 transform-set TS1 esp-aes esp-sha-hmac
crypto map CMAP 10 match address CRYPTO_1
crypto map CMAP 10 set peer 203.0.113.10
crypto map CMAP 10 set ikev1 transform-set TS1
crypto map CMAP 20 match address CRYPTO_2
crypto map CMAP 20 set peer 203.0.113.20
crypto map CMAP 20 set ikev1 transform-set TS1
crypto map CMAP interface outside
tunnel-group 203.0.113.10 type ipsec-l2l
tunnel-group 203.0.113.10 ipsec-attributes
  ikev1 pre-shared-key k1
tunnel-group 203.0.113.20 type ipsec-l2l
tunnel-group 203.0.113.20 ipsec-attributes
  ikev1 pre-shared-key k2
tunnel-group ANYCONNECT_RA type remote-access
"""
    plan, _, cand, dep = _run_vpn(cfg)
    codes = {d.code for d in plan.decisions}
    assert "VPN_ROUTE_LEAKAGE_RISK" in codes
    assert "VPN_SECURITY_UNKNOWN" in codes
    assert "UNSUPPORTED_SOURCE_FEATURE" in codes  # remote-access
    assert dep == ""
    ra_item = next(i for i in plan.items if "ANYCONNECT_RA" in i.source_references)
    assert ra_item.planning_status is PlanningStatus.MANUAL_REQUIRED


def test_crypto_acl_rejects_deny_and_protocol_specific_selectors():
    from types import SimpleNamespace
    from fwmigrate.conversion.cisco_asa_to_fortigate.planning.vpn import _crypto_acl_blocker

    permit = SimpleNamespace(action="permit", protocol="ip")
    inactive = SimpleNamespace(action="deny", protocol="ip", inactive=True)
    assert _crypto_acl_blocker([permit, inactive]) is None
    assert _crypto_acl_blocker([inactive])
    assert _crypto_acl_blocker([SimpleNamespace(action="deny", protocol="ip"), permit])
    assert _crypto_acl_blocker([SimpleNamespace(action="permit", protocol="tcp")])
    assert _crypto_acl_blocker([SimpleNamespace(action="permit", protocol="ip", time_range="BusinessHours")])
