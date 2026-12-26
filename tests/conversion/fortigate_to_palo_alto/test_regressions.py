"""Regression tests for FortiGate -> PAN-OS conversion bug fixes."""

from __future__ import annotations

from types import SimpleNamespace
import pytest

from fwmigrate.conversion.fortigate_to_palo_alto import (
    FortiGateToPaloAltoPlanner,
    InterfaceMapping,
    PANAutomationMode,
    PANMigrationOptions,
    PANMigrationStatus,
    VDOMMapping,
    run_migration_pipeline,
)
from fwmigrate.conversion.fortigate_to_palo_alto.options import ZoneMapping
from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
from fwmigrate.conversion.fortigate_to_palo_alto.models import (
    PANMigrationPlan,
    PlannedDHCPServer,
    PlannedNATRule,
    PlannedSchedule,
    PlannedSecurityRule,
    PlannedStaticRoute,
)
from fwmigrate.conversion.fortigate_to_palo_alto.plan_dependencies import (
    build_plan_dependency_index,
    item_key,
)
from fwmigrate.conversion.fortigate_to_palo_alto.planning.vpn import validate_vpn_parameters
from fwmigrate.conversion.fortigate_to_palo_alto.target.object_reuse import (
    classify_target_object_reuse,
)
from fwmigrate.conversion.fortigate_to_palo_alto.target.plan_validation import (
    PANRenderDisposition,
    assess_target_plan,
    validate_target_plan,
)
from fwmigrate.conversion.fortigate_to_palo_alto.validation import validate_plan
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.transform.effective_values import FGEffectiveValue
from fwmigrate.vendors.palo_alto.native import build_derived_views as build_pan_derived
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config


def _analyze_fgt(conf: str):
    result = FortiGateSourceReporter().analyze_source(conf)
    return result.extracted.config, result.derived


def _analyze_pan(xml: str):
    cfg = build_panos_config(xml)
    return SimpleNamespace(config=cfg, derived=build_pan_derived(cfg))


def _base_options(**kwargs):
    return PANMigrationOptions(
        vdoms={"root": VDOMMapping(vsys="vsys1", virtual_router="vr1")},
        **kwargs,
    )


def test_typed_reporting_fields_preserve_conversion_review_gates():
    source = '''config system interface
 edit port1
  set type physical
  set ip 192.0.2.1 255.255.255.0
  set secondary-IP enable
  set src-check disable
  config secondaryip
   edit 1
    set ip 192.0.2.2 255.255.255.0
   next
  end
 next
end
config vpn ipsec phase1-interface
 edit tunnel
  set transport tcp
 next
end
'''
    src, derived = _analyze_fgt(source)
    opts = _base_options(interfaces={"root": {"port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust")}})
    plan = FortiGateToPaloAltoPlanner().plan(src, derived, opts, include_interface_zones=True)
    interface = next(item for item in plan.interfaces if item.source_name == "port1")
    assert not any("Secondary IPv4 activation" in warning for warning in interface.warnings)
    assert any("preserved unsupported source semantics" in warning for warning in interface.warnings)
    vpn = next(item for item in plan.ike_crypto_profiles if item.source_name == "tunnel")
    assert vpn.status is PANMigrationStatus.MANUAL_REVIEW
    assert any("preserved unsupported source settings: transport" in warning for warning in vpn.warnings)


# ---------------------------------------------------------------------------
# 1. Wildcard mask bit polarity & delimiter conversion
# ---------------------------------------------------------------------------


def test_wildcard_mask_inverts_bits_and_normalizes_delimiter():
    conf = """
config firewall address
    edit "WC_SPACE"
        set type wildcard
        set wildcard 10.1.0.1 255.255.0.255
    next
    edit "WC_SLASH"
        set type wildcard
        set wildcard 10.2.0.5/255.0.255.255
    next
    edit "WC_BAD"
        set type wildcard
        set wildcard 10.3.0.0/24
    next
end
"""
    src, drv = _analyze_fgt(conf)
    plan = FortiGateToPaloAltoPlanner().plan(src, drv, _base_options())
    by_name = {item.source_name: item for item in plan.addresses}

    assert by_name["WC_SPACE"].status is PANMigrationStatus.SUPPORTED
    assert by_name["WC_SPACE"].address_type == "ip-wildcard"
    assert by_name["WC_SPACE"].value == "10.1.0.1/0.0.255.0"

    assert by_name["WC_SLASH"].status is PANMigrationStatus.SUPPORTED
    assert by_name["WC_SLASH"].address_type == "ip-wildcard"
    assert by_name["WC_SLASH"].value == "10.2.0.5/0.255.0.0"

    assert by_name["WC_BAD"].status is PANMigrationStatus.UNSUPPORTED

    rendered = PANSetRenderer().render(plan)
    assert "set vsys vsys1 address WC_SPACE ip-wildcard 10.1.0.1/0.0.255.0" in rendered.commands
    assert "set vsys vsys1 address WC_SLASH ip-wildcard 10.2.0.5/0.255.0.0" in rendered.commands


# ---------------------------------------------------------------------------
# 2. DHCP lease timeout seconds -> minutes conversion
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("lease_seconds", "expected_type", "expected_timeout", "supported"),
    [
        (0, "unlimited", None, True),
        (86400, "timeout", 1440, True),
        (604800, "timeout", 10080, True),
        (1209600, "timeout", 20160, True),
        (301, None, None, False),
        (200, None, None, False),
    ],
)
def test_dhcp_lease_time_converts_seconds_to_minutes(
    lease_seconds, expected_type, expected_timeout, supported
):
    conf = f"""
config system interface
    edit "port1"
        set vdom "root"
        set type physical
        set ip 192.0.2.1 255.255.255.0
    next
end
config system dhcp server
    edit 1
        set interface "port1"
        set status enable
        set server-type regular
        set ip-mode range
        set lease-time {lease_seconds}
        config ip-range
            edit 1
                set start-ip 192.0.2.10
                set end-ip 192.0.2.50
            next
        end
    next
end
"""
    src, drv = _analyze_fgt(conf)
    opts = _base_options(
        interfaces={"root": {"port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust")}}
    )
    plan = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    dhcp = plan.dhcp_servers[0]
    assert dhcp.lease_type == expected_type
    assert dhcp.lease_timeout == expected_timeout
    assert (dhcp.status is PANMigrationStatus.SUPPORTED) is supported


def test_validate_plan_rejects_bool_or_zero_dhcp_timeout():
    for bad_timeout in (True, 0, 1_000_001):
        plan = PANMigrationPlan(
            dhcp_servers=(
                PlannedDHCPServer(
                    source_vdom="root",
                    source_kind="dhcp_server",
                    source_object_type="dhcp_server",
                    source_name="1",
                    target_vsys="vsys1",
                    target_name="ethernet1/1",
                    status=PANMigrationStatus.SUPPORTED,
                    interface="ethernet1/1",
                    mode="enabled",
                    lease_type="timeout",
                    lease_timeout=bad_timeout,
                    ip_pools=("192.0.2.10-192.0.2.50",),
                ),
            )
        )
        validation = validate_plan(plan)
        assert any(issue.code == "invalid_dhcp_lease" for issue in validation.issues)


# ---------------------------------------------------------------------------
# 3. Target NAT overlap & static-route destination collision keys
# ---------------------------------------------------------------------------


def test_target_nat_overlap_and_route_destination_collision_block_planned_items():
    target_xml = """
<config>
  <devices>
    <entry name="localhost.localdomain" serial="00112233">
      <network>
        <virtual-router>
          <entry name="vr1">
            <routing-table>
              <ip>
                <static-route>
                  <entry name="existing-default">
                    <destination>0.0.0.0/0</destination>
                    <nexthop><ip-address>198.51.100.1</ip-address></nexthop>
                    <interface>ethernet1/2</interface>
                  </entry>
                </static-route>
              </ip>
            </routing-table>
          </entry>
        </virtual-router>
      </network>
      <vsys>
        <entry name="vsys1">
          <rulebase>
            <nat>
              <rules>
                <entry name="existing-snat">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>any</member></source>
                  <destination><member>any</member></destination>
                  <service>any</service>
                </entry>
              </rules>
            </nat>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
"""
    target = _analyze_pan(target_xml)
    route = PlannedStaticRoute(
        source_vdom="root",
        source_kind="static_route",
        source_object_type="static_route",
        source_name="1",
        source_policy_id=1,
        target_vsys="vsys1",
        target_name="1",
        status=PANMigrationStatus.SUPPORTED,
        destination="0.0.0.0/0",
        nexthop_type="ip-address",
        nexthop="198.51.100.254",
        interface="ethernet1/2",
        virtual_router="vr1",
    )
    nat = PlannedNATRule(
        source_vdom="root",
        source_kind="source_nat",
        source_object_type="nat_rule",
        source_name="outbound-nat",
        source_policy_id=10,
        target_vsys="vsys1",
        target_name="outbound-nat",
        status=PANMigrationStatus.SUPPORTED,
        from_zones=("trust",),
        to_zones=("untrust",),
        source_addresses=("any",),
        destination_addresses=("any",),
        service="any",
        to_interface="ethernet1/2",
        source_translation_type="dynamic-ip-and-port",
        source_interface_address=True,
    )
    plan = PANMigrationPlan(static_routes=(route,), nat_rules=(nat,))
    decisions = SimpleNamespace(decisions=())
    classifications = classify_target_object_reuse(plan, target, "00112233")
    deps = build_plan_dependency_index(plan, decisions)
    findings = validate_target_plan(plan, classifications, (), decisions, deps)
    dispositions, blockers = assess_target_plan(plan, classifications, (), decisions, deps)

    assert dispositions[item_key(route)] is PANRenderDisposition.BLOCK
    assert dispositions[item_key(nat)] is PANRenderDisposition.BLOCK
    assert "TARGET_NAME_CONFLICT" in blockers[item_key(route)]
    assert "TARGET_OBJECT_AMBIGUOUS" in blockers[item_key(nat)]
    assert all(finding.affected_item_keys for finding in findings)


# ---------------------------------------------------------------------------
# 4. ipv6_configured flag ordering in plan_policies
# ---------------------------------------------------------------------------


def test_ipv4_policy_with_vip_group_warning_is_partial_not_unsupported():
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
config firewall vipgrp
    edit "EMPTY_VIPGRP"
    next
end
config firewall policy
    edit 1
        set name "INBOUND"
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "EMPTY_VIPGRP"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""
    src, drv = _analyze_fgt(conf)
    opts = _base_options(
        interfaces={
            "root": {
                "port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "port2": InterfaceMapping(target_interface="ethernet1/2", target_zone="untrust"),
            }
        }
    )
    plan = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    rule = plan.security_rules[0]
    assert rule.status is PANMigrationStatus.PARTIAL
    assert not any("IPv6" in warning for warning in rule.warnings)


def test_ipv6_policy_still_classified_unsupported():
    conf = """
config system interface
    edit "port1"
        set vdom "root"
        set type physical
    next
    edit "port2"
        set vdom "root"
        set type physical
    next
end
config firewall address6
    edit "V6_NET"
        set type ipprefix
        set ip6 2001:db8::/64
    next
end
config firewall policy
    edit 1
        set name "V6_RULE"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr6 "V6_NET"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""
    src, drv = _analyze_fgt(conf)
    opts = _base_options(
        interfaces={
            "root": {
                "port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "port2": InterfaceMapping(target_interface="ethernet1/2", target_zone="untrust"),
            }
        }
    )
    plan = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    assert plan.security_rules[0].status is PANMigrationStatus.UNSUPPORTED


# ---------------------------------------------------------------------------
# 5. validate_vpn_parameters Phase 1 keylife effective-value check
# ---------------------------------------------------------------------------


def test_validate_vpn_parameters_blocks_overriding_effective_phase1_keylife():
    conf = """
config vpn ipsec phase1-interface
    edit "BRANCH_VPN"
        set interface "port2"
        set proposal aes256-sha256
        set dhgrp 14
        set remote-gw 203.0.113.10
        set psksecret ENC dummy
    next
end
"""
    src, _ = _analyze_fgt(conf)
    derived = SimpleNamespace(
        effective_values=(
            FGEffectiveValue(
                vdom="root",
                kind="ipsec_phase1",
                name="BRANCH_VPN",
                field="keylife",
                value=86400,
                version="7.2.13",
                reference="ref",
            ),
        )
    )
    with pytest.raises(ValueError, match="cannot replace verified effective source values"):
        validate_vpn_parameters(
            src,
            {"vpn_parameters": {"root/ipsec_phase1/BRANCH_VPN": {"lifetime_seconds": 3600}}},
            derived,
        )


# ---------------------------------------------------------------------------
# 6. Static route derived default destination
# ---------------------------------------------------------------------------


def test_static_route_uses_derived_default_destination():
    conf = """
config system interface
    edit "port2"
        set vdom "root"
        set type physical
        set ip 198.51.100.2 255.255.255.0
    next
end
config router static
    edit 1
        set gateway 198.51.100.1
        set device "port2"
        set distance 10
    next
end
"""
    src, _ = _analyze_fgt(conf)
    derived = SimpleNamespace(
        effective_values=(
            FGEffectiveValue(
                vdom="root",
                kind="static_route",
                name="1",
                field="dst",
                value="0.0.0.0 0.0.0.0",
                version="7.2.13",
                reference="ref",
            ),
        )
    )
    opts = _base_options(
        interfaces={"root": {"port2": InterfaceMapping(target_interface="ethernet1/2", target_zone="untrust")}}
    )
    plan = FortiGateToPaloAltoPlanner().plan(src, drv := derived, opts)
    del drv
    route = plan.static_routes[0]
    assert route.status is PANMigrationStatus.SUPPORTED
    assert route.destination == "0.0.0.0/0"


# ---------------------------------------------------------------------------
# 7. Zone deduplication, security rule descriptions, and name validation
# ---------------------------------------------------------------------------


def test_duplicate_zones_deduplicated_and_rule_description_name_validated():
    conf = """
config system interface
    edit "port1"
        set vdom "root"
        set type physical
        set ip 10.0.1.1 255.255.255.0
    next
    edit "port2"
        set vdom "root"
        set type physical
        set ip 10.0.2.1 255.255.255.0
    next
    edit "port3"
        set vdom "root"
        set type physical
        set ip 198.51.100.2 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "MULTI_LAN"
        set srcintf "port1" "port2"
        set dstintf "port3"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
    next
end
"""
    src, drv = _analyze_fgt(conf)
    opts = _base_options(
        interfaces={
            "root": {
                "port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "port2": InterfaceMapping(target_interface="ethernet1/2", target_zone="trust"),
                "port3": InterfaceMapping(target_interface="ethernet1/3", target_zone="untrust"),
            }
        }
    )
    plan = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    assert plan.security_rules[0].from_zones == ("trust",)
    assert plan.nat_rules[0].from_zones == ("trust",)

    bad_desc_rule = PlannedSecurityRule(
        source_vdom="root",
        source_kind="policy",
        source_object_type="security_rule",
        source_name="BAD_DESC",
        source_policy_id=2,
        target_vsys="vsys1",
        target_name="BAD_DESC",
        status=PANMigrationStatus.SUPPORTED,
        from_zones=("trust",),
        to_zones=("untrust",),
        sources=("0.0.0.0/0",),
        destinations=("0.0.0.0/0",),
        services=("any",),
        applications=("any",),
        action="allow",
        description="line1\rline2",
    )
    bad_name_schedule = PlannedSchedule(
        source_vdom="root",
        source_kind="recurring_schedule",
        source_object_type="schedule",
        source_name="BAD/SCHED",
        target_vsys="vsys1",
        target_name="BAD/SCHED",
        status=PANMigrationStatus.SUPPORTED,
        schedule_type="recurring",
        weekly=(("monday", "08:00", "17:00"),),
    )
    bad_plan = PANMigrationPlan(security_rules=(bad_desc_rule,), schedules=(bad_name_schedule,))
    validation = validate_plan(bad_plan)
    codes = {issue.code for issue in validation.issues}
    assert "invalid_target_description" in codes
    assert "invalid_target_object_name" in codes
    rendered = PANSetRenderer().render(bad_plan, validation)
    assert rendered.commands == ()


# ---------------------------------------------------------------------------
# 8a. Zone-targeted IP-pool SNAT
# ---------------------------------------------------------------------------


def test_zone_targeted_ip_pool_snat_renders_without_to_interface():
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
config system zone
    edit "WAN_ZONE"
        set interface "port2"
    next
end
config firewall ippool
    edit "SNAT_POOL"
        set startip 198.51.100.10
        set endip 198.51.100.20
        set type overload
    next
end
config firewall policy
    edit 1
        set name "OUTBOUND_POOL"
        set srcintf "port1"
        set dstintf "WAN_ZONE"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
        set ippool enable
        set poolname "SNAT_POOL"
    next
end
"""
    src, drv = _analyze_fgt(conf)
    opts = _base_options(
        interfaces={
            "root": {
                "port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "port2": InterfaceMapping(target_interface="ethernet1/2"),
            }
        },
        zones={"root": {"WAN_ZONE": ZoneMapping(target_zone="untrust")}},
    )
    result = run_migration_pipeline(
        src,
        drv,
        options=opts,
        automation_mode=PANAutomationMode.REVIEW_ONLY,
        workflow_mode="OFFLINE_EXPORT",
        include_interface_zones=True,
    )
    nat = result.plan.nat_rules[0]
    assert nat.status is PANMigrationStatus.SUPPORTED
    assert nat.to_interface is None
    assert nat.to_zones == ("untrust",)
    assert any("rulebase nat rules OUTBOUND_POOL source-translation dynamic-ip-and-port translated-address [ 198.51.100.10-198.51.100.20 ]" in cmd for cmd in result.rendered.commands)
    assert not any("to-interface" in cmd for cmd in result.rendered.commands)


# ---------------------------------------------------------------------------
# 8b. Port-forwarded VIP security rule service narrowing
# ---------------------------------------------------------------------------


def test_port_forwarded_vip_security_rule_partitions_disjoint_mixed_destinations():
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
    edit "OTHER_HOST"
        set type ipmask
        set subnet 10.0.0.50 255.255.255.255
    next
end
config firewall vip
    edit "VIP_WEB"
        set type static-nat
        set extip 198.51.100.10
        set mappedip 10.0.0.10
        set extintf "port2"
        set portforward enable
        set protocol tcp
        set extport 8443
        set mappedport 443
    next
end
config firewall policy
    edit 1
        set name "VIP_ONLY"
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "VIP_WEB"
        set action accept
        set schedule "always"
        set service "ALL"
    next
    edit 2
        set name "VIP_MIXED"
        set status enable
        set nat disable
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "VIP_WEB" "OTHER_HOST"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""
    src, drv = _analyze_fgt(conf)
    opts = _base_options(
        interfaces={
            "root": {
                "port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "port2": InterfaceMapping(target_interface="ethernet1/2", target_zone="untrust"),
            }
        }
    )
    plan = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    by_name = {rule.source_name: rule for rule in plan.security_rules}
    assert by_name["VIP_ONLY"].status is PANMigrationStatus.SUPPORTED
    assert by_name["VIP_ONLY"].services == ("FG-VIP-VIP_WEB-tcp-8443",)
    fragments = [row for row in plan.security_rules if row.source_name == "VIP_MIXED"]
    assert len(fragments) == 2
    assert all(row.status is PANMigrationStatus.SUPPORTED for row in fragments)
    assert fragments[0].destinations == ("VIP_WEB",)
    assert fragments[0].services == ("FG-VIP-VIP_WEB-tcp-8443",)
    assert fragments[1].destinations == ("OTHER_HOST",)
    assert fragments[1].services == ("any",)
    assert fragments[0].source_policy_id == fragments[1].source_policy_id == 2
    from fwmigrate.conversion.fortigate_to_palo_alto.plan_dependencies import build_plan_dependency_index, item_key
    from types import SimpleNamespace
    index = build_plan_dependency_index(plan, SimpleNamespace(decisions=()))
    assert item_key(fragments[0]) in index.dependents_by_item[item_key(fragments[1])]
    assert item_key(fragments[1]) in index.dependents_by_item[item_key(fragments[0])]
    # An ordinary destination overlapping a VIP's public address is not a safe partition.
    src, drv = _analyze_fgt(conf.replace("10.0.0.50 255.255.255.255", "198.51.100.10 255.255.255.255"))
    blocked = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    mixed = [row for row in blocked.security_rules if row.source_name == "VIP_MIXED"]
    assert len(mixed) == 1 and mixed[0].status is PANMigrationStatus.PARTIAL
    assert any("partition is unverified" in warning for warning in mixed[0].warnings)

    # Each external host keeps its own port; no address/service cross product.
    second_vip = """
    edit "VIP_API"
        set type static-nat
        set extip 198.51.100.11
        set mappedip 10.0.0.11
        set extintf "port2"
        set portforward enable
        set protocol tcp
        set extport 9443
        set mappedport 443
    next
"""
    two_vip_conf = conf.replace('end\nconfig firewall policy', second_vip + 'end\nconfig firewall policy')
    two_vip_conf = two_vip_conf.replace('set dstaddr "VIP_WEB" "OTHER_HOST"', 'set dstaddr "VIP_WEB" "VIP_API"')
    src, drv = _analyze_fgt(two_vip_conf)
    two_vip_plan = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    fragments = [row for row in two_vip_plan.security_rules if row.source_name == "VIP_MIXED"]
    assert [(row.destinations, row.services) for row in fragments] == [
        (("VIP_WEB",), ("FG-VIP-VIP_WEB-tcp-8443",)),
        (("VIP_API",), ("FG-VIP-VIP_API-tcp-9443",)),
    ]
    from fwmigrate.conversion.fortigate_to_palo_alto.plan_dependencies import expand_plan_dependents
    index = build_plan_dependency_index(two_vip_plan, SimpleNamespace(decisions=()))
    assert item_key(fragments[1]) in expand_plan_dependents(index, [item_key(fragments[0])])

    # The low-level renderer must also reject a partially blocked group.
    from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
    from fwmigrate.conversion.fortigate_to_palo_alto.target.plan_validation import PANRenderDisposition
    rendered = PANSetRenderer().render(two_vip_plan, dispositions={item_key(fragments[0]): PANRenderDisposition.BLOCK})
    assert all(row["render_disposition"] == "BLOCK" for row in rendered.report["items"]
               if row["source_object_type"] == "security_rule" and row["source_name"] == "VIP_MIXED")


# ---------------------------------------------------------------------------
# 8c. FortiGate action deny -> PAN-OS action drop (Option A)
# ---------------------------------------------------------------------------


def test_action_deny_maps_to_drop_and_flags_send_deny_packet_enable():
    conf = """
config system interface
    edit "port1"
        set vdom "root"
        set type physical
    next
    edit "port2"
        set vdom "root"
        set type physical
    next
end
config firewall policy
    edit 1
        set name "SILENT_DROP"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set schedule "always"
        set service "ALL"
        set send-deny-packet disable
    next
    edit 2
        set name "ACTIVE_REJECT"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set schedule "always"
        set service "ALL"
        set send-deny-packet enable
    next
end
"""
    src, drv = _analyze_fgt(conf)
    opts = _base_options(
        interfaces={
            "root": {
                "port1": InterfaceMapping(target_interface="ethernet1/1", target_zone="trust"),
                "port2": InterfaceMapping(target_interface="ethernet1/2", target_zone="untrust"),
            }
        }
    )
    plan = FortiGateToPaloAltoPlanner().plan(src, drv, opts, include_interface_zones=True)
    by_name = {rule.source_name: rule for rule in plan.security_rules}
    assert by_name["SILENT_DROP"].status is PANMigrationStatus.SUPPORTED
    assert by_name["SILENT_DROP"].action == "drop"
    assert by_name["ACTIVE_REJECT"].status is PANMigrationStatus.PARTIAL
    assert any("send-deny-packet" in w for w in by_name["ACTIVE_REJECT"].warnings)

    rendered = PANSetRenderer().render(plan)
    assert "set vsys vsys1 rulebase security rules SILENT_DROP action drop" in rendered.commands


def test_crypto_lifetime_exact_minutes_and_aes192_proposal():
    from fwmigrate.conversion.fortigate_to_palo_alto.planning.vpn import PROPOSALS, crypto_lifetime
    assert crypto_lifetime(66000) == ("minutes", 1100)
    assert crypto_lifetime(66001) is None
    assert PROPOSALS["aes192-sha256"] == ("aes-192-cbc", "sha256")


def test_vip_external_host_normalizes_literal_and_preserves_unknown():
    from types import SimpleNamespace
    from fwmigrate.conversion.fortigate_to_palo_alto.planning.nat import _vip_external_host
    assert _vip_external_host(SimpleNamespace(destination_addresses=("198.51.100.1",))) == "198.51.100.1"
    for addresses in ((), ("0.0.0.0",), ("198.51.100.1-198.51.100.20",), ("unresolved-object",)):
        assert _vip_external_host(SimpleNamespace(destination_addresses=addresses)) is None


def test_pipeline_validates_once_and_returns_the_authoritative_render_validation(monkeypatch):
    from fwmigrate.conversion.fortigate_to_palo_alto.rendering import renderer

    config, derived = _analyze_fgt("""config firewall address
    edit "host"
        set subnet 192.0.2.10 255.255.255.255
    next
end
""")
    calls = []
    original = renderer.validate_plan

    def counted(plan, **kwargs):
        calls.append(plan)
        return original(plan, **kwargs)

    monkeypatch.setattr(renderer, "validate_plan", counted)
    result = run_migration_pipeline(config, derived)
    assert len(calls) == 1
    assert calls[0] is result.plan
    assert result.validation == original(result.plan)
    # Public rendering still independently validates any supplied result.
    assert PANSetRenderer().render(result.plan, result.validation).report
    assert len(calls) == 2
