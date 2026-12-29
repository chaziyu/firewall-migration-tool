"""Regression tests for FortiGate -> PAN-OS scope & usability improvements."""

from __future__ import annotations

from fwmigrate.conversion.fortigate_to_palo_alto import (
    FortiGateToPaloAltoPlanner,
    InterfaceMapping,
    PANMigrationOptions,
    PANMigrationStatus,
    VDOMMapping,
)
from fwmigrate.conversion.fortigate_to_palo_alto.models import (
    PANMigrationPlan,
    PlannedSecurityRule,
)
from fwmigrate.conversion.fortigate_to_palo_alto.plan_dependencies import (
    build_plan_dependency_index,
    item_key,
    route_fragment_groups,
    target_identity,
)
from fwmigrate.conversion.fortigate_to_palo_alto.planning.addresses import normalize_address_subnet, plan_addresses
from fwmigrate.conversion.fortigate_to_palo_alto.planning.nat import _service_matches
from fwmigrate.conversion.fortigate_to_palo_alto.planning.routing import plan_routes, resolve_route_destination
from fwmigrate.conversion.fortigate_to_palo_alto.planning.services import verified_native_all_scopes
from fwmigrate.conversion.fortigate_to_palo_alto.planning.vips import vip_port_translation, vip_ports_disjoint, vip_translation
from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
from fwmigrate.conversion.fortigate_to_palo_alto.target.plan_validation import PANRenderDisposition
from fwmigrate.conversion.fortigate_to_palo_alto.validation import validate_plan
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress, FGAddressGroup
from fwmigrate.vendors.fortigate.model.routing.static_route import FGStaticRoute
from fwmigrate.vendors.fortigate.model.objects.service import FGService, FGServiceGroup
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.nat.vip import FGVIP
from fwmigrate.vendors.fortigate.model.vpn.ipsec import FGIPsecPhase1, FGIPsecPhase2
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.transform.effective_values import effective_value
from fwmigrate.vendors.fortigate.transform.services import transform_services


def _analyze(conf: str):
    res = FortiGateSourceReporter().analyze_source(conf)
    return res.extracted.config, res.derived


def _options(**kwargs):
    return PANMigrationOptions(
        vdoms={"root": VDOMMapping(vsys="vsys1", virtual_router="vr1")},
        **kwargs,
    )


def _plan_and_render(conf: str, opts: PANMigrationOptions):
    src, drv = _analyze(conf)
    plan = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    validation = validate_plan(plan)
    rendered = PANSetRenderer().render(plan, validation)
    return plan, validation, rendered


def test_predefined_static_tcp_udp_services_expand_and_custom_overrides_win():
    conf = """
config system interface
    edit "port1"
        set vdom "root"
        set type physical
        set ip 10.0.0.1 255.255.255.0
    next
    edit "port2"
        set vdom "root"
        set type physical
        set ip 198.51.100.2 255.255.255.0
    next
end
config firewall service custom
    edit "SSH"
        set tcp-portrange 2222
    next
end
config firewall policy
    edit 1
        set name "MGMT_AND_TIME"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "SSH" "RDP" "NTP" "SNMP" "SMB"
        set nat enable
    next
    edit 2
        set name "ALG_FTP"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "FTP"
    next
end
"""
    opts = _options(
        interfaces={
            "root": {
                "port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "port2": InterfaceMapping(target_interface="ethernet1/2", target_zone="untrust"),
            }
        }
    )
    plan, _, _ = _plan_and_render(conf, opts)
    svcs = {item.source_name: item for item in plan.services}
    grps = {item.source_name: item for item in plan.service_groups}
    rules = {item.source_name: item for item in plan.security_rules}

    assert svcs["SSH"].destination_port == "2222"
    assert svcs["RDP"].destination_port == "3389"
    assert svcs["RDP"].protocol == "tcp"
    assert svcs["SMB"].destination_port == "445"
    assert svcs["FG-NTP-UDP"].destination_port == "123"
    assert svcs["FG-SNMP-UDP"].destination_port == "161-162"
    assert grps["NTP"].members == ("FG-NTP-TCP", "FG-NTP-UDP")
    assert grps["SNMP"].members == ("FG-SNMP-TCP", "FG-SNMP-UDP")

    assert rules["MGMT_AND_TIME"].status is PANMigrationStatus.SUPPORTED
    assert rules["ALG_FTP"].status is PANMigrationStatus.PARTIAL
    assert any("FTP" in w for w in rules["ALG_FTP"].warnings)

    nats = [item for item in plan.nat_rules if item.source_policy_id == 1]
    assert len(nats) == 7
    assert all(item.status is PANMigrationStatus.SUPPORTED for item in nats)


def test_fortios_746_defaults_and_builtin_all_without_subnet_on_any_version():
    conf_746 = """#config-version=FG200F-7.4.6-FW-build2726
config system interface
    edit "port1"
        set vdom "root"
        set type physical
        set ip 10.0.0.1 255.255.255.0
    next
end
config firewall address
    edit "all"
        set uuid 11111111-1111-1111-1111-111111111111
    next
end
config firewall policy
    edit 1
        set name "DEFAULT_DENY"
        set srcintf "port1"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
end
"""
    src, drv = _analyze(conf_746)
    assert effective_value(drv, "root", "policy", 1, "action") == "deny"
    opts = _options(
        interfaces={"root": {"port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust")}}
    )
    plan = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    assert plan.addresses[0].value == "0.0.0.0/0"
    assert plan.addresses[0].status is PANMigrationStatus.SUPPORTED
    assert plan.security_rules[0].action == "drop"
    assert plan.security_rules[0].status is PANMigrationStatus.SUPPORTED

    conf_600 = conf_746.replace("7.4.6", "6.0.0")
    src_old, drv_old = _analyze(conf_600)
    assert effective_value(drv_old, "root", "policy", 1, "action") is None
    plan_old = FortiGateToPaloAltoPlanner().plan(src_old, drv_old, opts, include_interface_zones=True)
    assert plan_old.addresses[0].value == "0.0.0.0/0"
    assert plan_old.addresses[0].status is PANMigrationStatus.SUPPORTED


def test_zone_disjoint_rules_do_not_cascade_block_while_overlapping_rules_do():
    conf = """
config system interface
    edit "lan"
        set vdom "root"
        set type physical
        set ip 10.0.0.1 255.255.255.0
    next
    edit "dmz"
        set vdom "root"
        set type physical
        set ip 10.0.1.1 255.255.255.0
    next
    edit "wan"
        set vdom "root"
        set type physical
        set ip 198.51.100.2 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "BAD_LAN_TO_WAN"
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "FTP"
    next
    edit 2
        set name "CLEAN_DMZ_TO_WAN"
        set srcintf "dmz"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
    next
    edit 3
        set name "BLOCKED_BY_RULE1_LAN_TO_WAN"
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
    next
end
"""
    opts = _options(
        interfaces={
            "root": {
                "lan": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "dmz": InterfaceMapping(target_interface="ethernet1/2", target_zone="dmz"),
                "wan": InterfaceMapping(target_interface="ethernet1/3", target_zone="untrust"),
            }
        }
    )
    plan, validation, rendered = _plan_and_render(conf, opts)
    rules_by_name = {rule.source_name: rule for rule in plan.security_rules}
    assert target_identity(rules_by_name["CLEAN_DMZ_TO_WAN"]) in validation.renderable_item_keys
    assert target_identity(rules_by_name["BLOCKED_BY_RULE1_LAN_TO_WAN"]) not in validation.renderable_item_keys
    assert any("CLEAN_DMZ_TO_WAN" in cmd for cmd in rendered.commands)
    assert not any("BLOCKED_BY_RULE1_LAN_TO_WAN" in cmd for cmd in rendered.commands)


def test_any_zone_rule_still_blocks_subsequent_rules():
    r1 = PlannedSecurityRule(
        source_vdom="root", source_kind="policy", source_object_type="security_rule",
        source_name="ANY_BAD", source_policy_id=1, target_vsys="vsys1", target_name="ANY_BAD",
        status=PANMigrationStatus.PARTIAL, from_zones=("any",), to_zones=("untrust",),
        sources=("0.0.0.0/0",), destinations=("0.0.0.0/0",), services=("any",), applications=("any",),
        action="drop",
    )
    r2 = PlannedSecurityRule(
        source_vdom="root", source_kind="policy", source_object_type="security_rule",
        source_name="DMZ_GOOD", source_policy_id=2, target_vsys="vsys1", target_name="DMZ_GOOD",
        status=PANMigrationStatus.SUPPORTED, from_zones=("dmz",), to_zones=("untrust",),
        sources=("0.0.0.0/0",), destinations=("0.0.0.0/0",), services=("any",), applications=("any",),
        action="allow",
    )
    validation = validate_plan(PANMigrationPlan(security_rules=(r1, r2)))
    assert any(issue.code == "policy_predecessor_not_renderable" for issue in validation.issues)


def test_service_group_comment_and_address_tagging_do_not_block_rendering():
    conf = """
config system interface
    edit "port1"
        set vdom "root"
        set type physical
        set ip 10.0.0.1 255.255.255.0
    next
    edit "port2"
        set vdom "root"
        set type physical
        set ip 198.51.100.2 255.255.255.0
    next
end
config firewall address
    edit "TAGGED_HOST"
        set type ipmask
        set subnet 10.0.0.10 255.255.255.255
        config tagging
            edit "env"
                set category "Tier"
                set tags "prod"
            next
        end
    next
end
config firewall addrgrp
    edit "TAGGED_GRP"
        set member "TAGGED_HOST"
        config tagging
            edit "env"
                set category "Tier"
                set tags "prod"
            next
        end
    next
end
config firewall service custom
    edit "APP_8080"
        set tcp-portrange 8080
    next
end
config firewall service group
    edit "APP_SVCS"
        set member "APP_8080"
        set comment "Group description"
    next
end
config firewall policy
    edit 1
        set name "ALLOW_TAGGED"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "TAGGED_GRP"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "APP_SVCS"
    next
end
"""
    opts = _options(
        interfaces={
            "root": {
                "port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "port2": InterfaceMapping(target_interface="ethernet1/2", target_zone="untrust"),
            }
        }
    )
    plan, _, rendered = _plan_and_render(conf, opts)
    assert plan.addresses[0].status is PANMigrationStatus.SUPPORTED
    assert any("source-only" in w for w in plan.addresses[0].warnings)
    assert plan.address_groups[0].status is PANMigrationStatus.SUPPORTED
    assert plan.service_groups[0].status is PANMigrationStatus.SUPPORTED
    assert any("source-only" in w for w in plan.service_groups[0].warnings)
    assert plan.security_rules[0].status is PANMigrationStatus.SUPPORTED
    assert any("rulebase security rules ALLOW_TAGGED " in cmd for cmd in rendered.commands)
    assert any("service-group APP_SVCS members" in cmd for cmd in rendered.commands)


def test_outbound_all_snat_and_dmz_vip_do_not_deadlock():
    conf = """
config system interface
    edit "lan"
        set vdom "root"
        set type physical
        set ip 10.0.0.1 255.255.255.0
    next
    edit "dmz"
        set vdom "root"
        set type physical
        set ip 172.16.10.1 255.255.255.0
    next
    edit "wan"
        set vdom "root"
        set type physical
        set ip 198.51.100.2 255.255.255.0
    next
end
config firewall vip
    edit "DMZ_WEB_VIP"
        set extip 198.51.100.20
        set mappedip 172.16.10.20
        set extintf "wan"
        set type static-nat
    next
end
config firewall policy
    edit 1
        set name "LAN_OUTBOUND_SNAT"
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
    next
    edit 2
        set name "WAN_TO_DMZ_VIP"
        set srcintf "wan"
        set dstintf "dmz"
        set srcaddr "all"
        set dstaddr "DMZ_WEB_VIP"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""
    opts = _options(
        interfaces={
            "root": {
                "lan": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "dmz": InterfaceMapping(target_interface="ethernet1/2", target_zone="dmz"),
                "wan": InterfaceMapping(target_interface="ethernet1/3", target_zone="untrust"),
            }
        }
    )
    plan, _, rendered = _plan_and_render(conf, opts)
    assert all(nat.status is PANMigrationStatus.SUPPORTED for nat in plan.nat_rules)
    assert all(rule.status is PANMigrationStatus.SUPPORTED for rule in plan.security_rules)
    assert any("rulebase nat rules LAN_OUTBOUND_SNAT " in cmd for cmd in rendered.commands)
    assert any("rulebase nat rules DMZ_WEB_VIP " in cmd for cmd in rendered.commands)


def test_same_zone_static_vip_still_flags_reverse_snat_while_portforward_does_not():
    base_ifaces = """
config system interface
    edit "lan"
        set vdom "root"
        set type physical
        set ip 10.0.0.1 255.255.255.0
    next
    edit "wan"
        set vdom "root"
        set type physical
        set ip 198.51.100.2 255.255.255.0
    next
end
"""
    policies = """
config firewall policy
    edit 1
        set name "LAN_OUTBOUND_SNAT"
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
    next
    edit 2
        set name "WAN_TO_LAN_VIP"
        set srcintf "wan"
        set dstintf "lan"
        set srcaddr "all"
        set dstaddr "LAN_VIP"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""
    opts = _options(
        interfaces={
            "root": {
                "lan": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "wan": InterfaceMapping(target_interface="ethernet1/2", target_zone="untrust"),
            }
        }
    )
    static_vip_conf = base_ifaces + """
config firewall vip
    edit "LAN_VIP"
        set extip 198.51.100.30
        set mappedip 10.0.0.30
        set extintf "wan"
        set type static-nat
    next
end
""" + policies
    src1, drv1 = _analyze(static_vip_conf)
    plan1 = FortiGateToPaloAltoPlanner().plan(src1, drv1, opts, include_interface_zones=True)
    assert all(any("SNAT/DNAT precedence" in w for w in nat.warnings) for nat in plan1.nat_rules)

    pf_vip_conf = base_ifaces + """
config firewall vip
    edit "LAN_VIP"
        set extip 198.51.100.30
        set mappedip 10.0.0.30
        set extintf "wan"
        set type static-nat
        set portforward enable
        set protocol tcp
        set extport 8443
        set mappedport 443
    next
end
""" + policies
    src2, drv2 = _analyze(pf_vip_conf)
    plan2 = FortiGateToPaloAltoPlanner().plan(src2, drv2, opts, include_interface_zones=True)
    assert all(nat.status is PANMigrationStatus.SUPPORTED for nat in plan2.nat_rules)


def test_address_netmask_normalization_and_group_metadata():
    assert normalize_address_subnet("10.240.15.0 255.255.0.0") == "10.240.0.0/16"
    assert normalize_address_subnet("10.240.5.0/23") == "10.240.4.0/23"
    assert normalize_address_subnet("192.0.2.10/32") == "192.0.2.10/32"
    assert normalize_address_subnet("192.0.2.10 255.0.255.0") is None
    assert normalize_address_subnet("192.0.2.10 0.0.0.255") is None
    src = FortiGateConfig(objects={"addresses": [
        FGAddress(name="net", type="ipmask", subnet="10.240.15.0 255.255.0.0"),
        FGAddress(name="host", type="fqdn", fqdn="host.example.invalid"),
        FGAddress(name="wild", type="fqdn", fqdn="*.example.invalid"),
    ], "address_groups": [
        FGAddressGroup(name="netgroup", type="folder", category="default", allow_routing="enable", members=["net"]),
        FGAddressGroup(name="excluded", members=["net", "host"], exclude="enable", exclude_members=["host"]),
    ]})
    addresses, groups, _ = plan_addresses(src, _options())
    assert addresses[0].value == "10.240.0.0/16"
    assert addresses[0].status is PANMigrationStatus.SUPPORTED
    assert addresses[1].status is PANMigrationStatus.SUPPORTED
    assert addresses[2].status is PANMigrationStatus.UNSUPPORTED
    assert groups[0].status is PANMigrationStatus.SUPPORTED
    assert groups[1].status is not PANMigrationStatus.SUPPORTED


def test_named_static_route_expansion_is_complete_and_atomic():
    src = FortiGateConfig(objects={"addresses": [
        FGAddress(name="A", type="ipmask", subnet="192.0.2.0/25"),
        FGAddress(name="B", type="ipmask", subnet="192.0.2.128/25"),
    ], "address_groups": [
        FGAddressGroup(name="G", type="default", members=["A", "B"], allow_routing="enable"),
        FGAddressGroup(name="bad", members=["A", "missing"]),
    ]},
        routing={
            "static_routes": [FGStaticRoute(seq_num=10, dstaddr="G", blackhole="enable", distance=10)],
        })
    assert resolve_route_destination(src, "root", "G") == (("192.0.2.0/25", "192.0.2.128/25"), None)
    assert resolve_route_destination(src, "root", "bad")[0] == ()
    routes = plan_routes(src, _options())
    assert len(routes) == 2
    assert all(route.status is PANMigrationStatus.SUPPORTED for route in routes)
    assert len({route.target_name for route in routes}) == 2
    plan = PANMigrationPlan(static_routes=routes)
    assert len(route_fragment_groups(plan)) == 1
    deps = build_plan_dependency_index(plan, None).dependents_by_item
    assert item_key(routes[1]) in deps[item_key(routes[0])]
    rendered = PANSetRenderer().render(plan, dispositions={item_key(routes[0]): PANRenderDisposition.BLOCK})
    assert not rendered.commands
    assert all(row["render_disposition"] == "BLOCK" for row in rendered.report["items"])


def test_vip_identical_port_ranges_do_not_translate_or_prove_overlap_independent():
    vip = FGVIP(name="media", type="static-nat", extip="198.51.100.10", mappedip=["192.0.2.10"],
                portforward="enable", protocol="udp", extport="10000-10100", mappedport="10000-10100",
                portmapping_type="1-to-1", raw_extra={"portmapping-type": "1-to-1"})
    assert vip_port_translation(vip) == ("udp", "10000-10100", None)
    assert not vip_translation(vip)[2]
    assert not vip_ports_disjoint(vip_port_translation(vip), ("udp", "10099-10200", None))
    assert vip_ports_disjoint(vip_port_translation(vip), ("udp", "10101-10200", None))
    assert vip_port_translation(vip.model_copy(update={"mappedport": "20000-20100"})) is None
    assert vip_port_translation(vip.model_copy(update={"portmapping_type": "m-to-n", "raw_extra": {}})) is None


def test_explicit_all_requires_verified_protocol_zero_and_no_custom_override():
    source = FortiGateConfig(objects={"services": [FGService(name="ALL", protocol="IP", protocol_number=0)], "service_groups": [FGServiceGroup(name="G", members=["ALL"])]})
    assert verified_native_all_scopes(source) == {"root"}
    views = transform_services(source)
    assert _service_matches(["ALL"], "root", views, native_all=True) == ("ALL",)
    assert _service_matches(["G"], "root", views, native_all=True) is None
    for service in (FGService(name="ALL", protocol="IP", protocol_number=47),
                    FGService(name="ALL", protocol="IP")):
        changed = source.model_copy(update={
            "objects": source.objects.model_copy(update={"services": [service]})
        })
        assert not verified_native_all_scopes(changed)


def test_vpn_retirement_never_emits_credentials():
    src = FortiGateConfig(vpn={"ipsec_phase1": [FGIPsecPhase1(name="branch", remote_gw="198.51.100.10", psk_configured=True)], "ipsec_phase2": [FGIPsecPhase2(name="p2", phase1name="branch", src_subnet="192.0.2.7/24", dst_subnet="198.51.100.0/24")]})
    plan = FortiGateToPaloAltoPlanner().plan(src, None, _options())
    assert {issue.source.source_name for issue in plan.issues if issue.code.startswith("VPN_")} == {"branch", "p2"}
    rendered = PANSetRenderer().render(plan)
    assert not rendered.commands
    assert "198.51.100.10" not in str(rendered.report)



def test_unverified_policy_and_central_snat_scope_blocks_planning():
    from fwmigrate.vendors.fortigate.model.common.scope import FGSourceScope
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
    from fwmigrate.vendors.fortigate.model.nat.central_snat import FGCentralSNAT

    unknown = FGSourceScope(kind="unknown")
    config = FortiGateConfig(
        firewall={"firewall_policies": [FGFirewallPolicy(policy_id=1, source_scope=unknown)]},
        nat={"central_snat_rules": [FGCentralSNAT(policy_id=2, source_scope=unknown)]},
    )
    plan = FortiGateToPaloAltoPlanner().plan(config, None)
    assert {issue.source.source_kind for issue in plan.issues} == {"firewall_policies", "central_snat_rules"}
    assert all(issue.code == "source_scope_unverified" for issue in plan.issues)
    assert not plan.security_rules and not plan.nat_rules
