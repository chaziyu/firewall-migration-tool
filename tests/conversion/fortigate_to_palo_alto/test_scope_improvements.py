"""Regression tests for FortiGate -> PAN-OS scope & usability improvements."""

from __future__ import annotations

from fwmigrate.conversion.fortigate_to_palo_alto import (
    FortiGateToPaloAltoPlanner,
    InterfaceMapping,
    PANAutomationMode,
    PANMigrationOptions,
    PANMigrationStatus,
    VDOMMapping,
    run_migration_pipeline,
)
from fwmigrate.conversion.fortigate_to_palo_alto.design.deterministic import build_deterministic_draft
from fwmigrate.conversion.fortigate_to_palo_alto.models import PANMigrationPlan, PlannedSecurityRule
from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
from fwmigrate.conversion.fortigate_to_palo_alto.validation import validate_plan
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.transform.effective_values import effective_value


def _analyze(conf: str):
    res = FortiGateSourceReporter().analyze_source(conf)
    return res.extracted.config, res.derived


def _options(**kwargs):
    return PANMigrationOptions(
        vdoms={"root": VDOMMapping(vsys="vsys1", virtual_router="vr1")},
        **kwargs,
    )


# ---------------------------------------------------------------------------
# 1. Predefined static TCP/UDP services
# ---------------------------------------------------------------------------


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
    src, drv = _analyze(conf)
    opts = _options(
        interfaces={
            "root": {
                "port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "port2": InterfaceMapping(target_interface="ethernet1/2", target_zone="untrust"),
            }
        }
    )
    res = run_migration_pipeline(
        src,
        drv,
        options=opts,
        automation_mode=PANAutomationMode.REVIEW_ONLY,
        workflow_mode="OFFLINE_EXPORT",
        include_interface_zones=True,
    )
    svcs = {item.source_name: item for item in res.plan.services}
    grps = {item.source_name: item for item in res.plan.service_groups}
    rules = {item.source_name: item for item in res.plan.security_rules}

    # Custom SSH overrides predefined port 22.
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

    # Predefined services on NAT rule also expand cleanly.
    nats = [item for item in res.plan.nat_rules if item.source_policy_id == 1]
    assert len(nats) == 7  # SSH, RDP, FG-NTP-TCP, FG-NTP-UDP, FG-SNMP-TCP, FG-SNMP-UDP, SMB
    assert all(item.status is PANMigrationStatus.SUPPORTED for item in nats)


# ---------------------------------------------------------------------------
# 2. Broadened 7.4.6 defaults & built-in edit "all" handling
# ---------------------------------------------------------------------------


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

    # Even on an unverified version (e.g., 6.0.0), built-in edit "all" without subnet still works.
    conf_600 = conf_746.replace("7.4.6", "6.0.0")
    src_old, drv_old = _analyze(conf_600)
    assert effective_value(drv_old, "root", "policy", 1, "action") is None
    plan_old = FortiGateToPaloAltoPlanner().plan(src_old, drv_old, opts, include_interface_zones=True)
    assert plan_old.addresses[0].value == "0.0.0.0/0"
    assert plan_old.addresses[0].status is PANMigrationStatus.SUPPORTED


# ---------------------------------------------------------------------------
# 3. Zone-overlap-aware policy-order precedence cascade
# ---------------------------------------------------------------------------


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
    src, drv = _analyze(conf)
    opts = _options(
        interfaces={
            "root": {
                "lan": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "dmz": InterfaceMapping(target_interface="ethernet1/2", target_zone="dmz"),
                "wan": InterfaceMapping(target_interface="ethernet1/3", target_zone="untrust"),
            }
        }
    )
    res = run_migration_pipeline(
        src,
        drv,
        options=opts,
        automation_mode=PANAutomationMode.REVIEW_ONLY,
        workflow_mode="OFFLINE_EXPORT",
        include_interface_zones=True,
    )
    rules_by_name = {rule.source_name: rule for rule in res.plan.security_rules}
    assert item_key_in_renderable(res, rules_by_name["CLEAN_DMZ_TO_WAN"]) is True
    assert item_key_in_renderable(res, rules_by_name["BLOCKED_BY_RULE1_LAN_TO_WAN"]) is False
    assert any("CLEAN_DMZ_TO_WAN" in cmd for cmd in res.rendered.commands)
    assert not any("BLOCKED_BY_RULE1_LAN_TO_WAN" in cmd for cmd in res.rendered.commands)

    # Also verify build_deterministic_draft handles tuple predecessors cleanly.
    draft = build_deterministic_draft(
        src,
        drv,
        res.decisions,
        source_digest="test-digest",
        workflow_mode="OFFLINE_EXPORT",
    )
    draft_rules = {row["source_name"]: row for row in draft.configuration if row["family"] == "security_rule"}
    assert draft_rules["CLEAN_DMZ_TO_WAN"]["status"] == "READY"
    assert draft_rules["BLOCKED_BY_RULE1_LAN_TO_WAN"]["status"] != "READY"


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


def item_key_in_renderable(res, item):
    from fwmigrate.conversion.fortigate_to_palo_alto.plan_dependencies import target_identity

    return target_identity(item) in res.validation.renderable_item_keys


# ---------------------------------------------------------------------------
# 4. Non-functional metadata notes do not block rendering
# ---------------------------------------------------------------------------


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
    src, drv = _analyze(conf)
    opts = _options(
        interfaces={
            "root": {
                "port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "port2": InterfaceMapping(target_interface="ethernet1/2", target_zone="untrust"),
            }
        }
    )
    plan = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    assert plan.addresses[0].status is PANMigrationStatus.SUPPORTED
    assert any("source-only" in w for w in plan.addresses[0].warnings)
    assert plan.address_groups[0].status is PANMigrationStatus.SUPPORTED
    assert plan.service_groups[0].status is PANMigrationStatus.SUPPORTED
    assert any("source-only" in w for w in plan.service_groups[0].warnings)
    assert plan.security_rules[0].status is PANMigrationStatus.SUPPORTED

    rendered = PANSetRenderer().render(plan)
    assert any("rulebase security rules ALLOW_TAGGED " in cmd for cmd in rendered.commands)
    assert any("service-group APP_SVCS members" in cmd for cmd in rendered.commands)


# ---------------------------------------------------------------------------
# 5. Zone- and port-forward-aware SNAT / VIP independence
# ---------------------------------------------------------------------------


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
    src, drv = _analyze(conf)
    opts = _options(
        interfaces={
            "root": {
                "lan": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "dmz": InterfaceMapping(target_interface="ethernet1/2", target_zone="dmz"),
                "wan": InterfaceMapping(target_interface="ethernet1/3", target_zone="untrust"),
            }
        }
    )
    res = run_migration_pipeline(
        src,
        drv,
        options=opts,
        automation_mode=PANAutomationMode.REVIEW_ONLY,
        workflow_mode="OFFLINE_EXPORT",
        include_interface_zones=True,
    )
    assert all(nat.status is PANMigrationStatus.SUPPORTED for nat in res.plan.nat_rules)
    assert all(rule.status is PANMigrationStatus.SUPPORTED for rule in res.plan.security_rules)
    assert any("rulebase nat rules LAN_OUTBOUND_SNAT " in cmd for cmd in res.rendered.commands)
    assert any("rulebase nat rules DMZ_WEB_VIP " in cmd for cmd in res.rendered.commands)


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

    # 1:1 static VIP inside same LAN zone -> reverse-SNAT overlap MUST remain flagged.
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
    assert all(
        any("SNAT/DNAT precedence" in w for w in nat.warnings)
        for nat in plan1.nat_rules
    )

    # Port-forwarded VIP inside same LAN zone -> no reverse-SNAT conflict.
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
