"""Tests for independent Cisco ASA -> Palo Alto PAN-OS 11.1 migration pair."""

from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source
from fwmigrate.conversion.cisco_asa_to_palo_alto import (
    ASAPAMigrationOptions,
    PlanningStatus,
    ValidationStatus,
    convert,
)


def _clean_pan_snap():
    return {
        "version": "11.1",
        "is_panorama": False,
        "available_vsys": ["vsys1"],
        "present_sections": [
            ("interface", "vsys1"),
            ("zone", "vsys1"),
            ("address", "vsys1"),
            ("address-group", "vsys1"),
            ("service", "vsys1"),
            ("service-group", "vsys1"),
            ("schedule", "vsys1"),
            ("static-route", "vsys1"),
            ("nat-rule", "vsys1"),
            ("security-rule", "vsys1"),
        ],
        "objects": [
            {"section": "interface", "vsys": "vsys1", "name": "ethernet1/1", "values": {}},
            {"section": "interface", "vsys": "vsys1", "name": "ethernet1/2", "values": {}},
        ],
    }


def test_pan_services_split_and_non_tcp_protocol_mapping():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1
object service MIXED_WEB
  service tcp-udp destination eq 443
access-list INSIDE_IN extended permit object MIXED_WEB any host 8.8.8.8
access-list INSIDE_IN extended permit icmp any host 8.8.8.8
access-list INSIDE_IN extended permit ospf any host 8.8.8.8
access-group INSIDE_IN in interface inside
"""
    analysis = extract_cisco_asa_source(cfg)
    opts = ASAPAMigrationOptions(
        interface_mapping={"inside": "ethernet1/1", "outside": "ethernet1/2"},
        zone_mapping={"inside": "trust", "outside": "untrust"},
        authorized_configure_interfaces=("ethernet1/1", "ethernet1/2"),
        allow_default_route_egress=True,
    )
    res = convert(analysis, opts, target_snapshot=_clean_pan_snap())
    assert res.plan.deployment_ready is True
    # MIXED_WEB splits into tcp and udp service objects + service-group
    svcs = [i for i in res.plan.items if i.family == "service"]
    grps = [i for i in res.plan.items if i.family == "service_group"]
    assert len(svcs) == 2
    assert len(grps) == 1
    # ICMP uses verified application 'icmp' and service 'application-default', never 'any'+'any'
    sec_rules = [i for i in res.plan.items if i.family == "security_rule"]
    icmp_rule = sec_rules[1].fields_dict()
    assert icmp_rule["application"] == ("icmp",)
    assert icmp_rule["service"] == ("application-default",)
    assert "set vsys vsys1 rulebase security rules" in res.deployable_text


def test_pan_prenat_address_and_postnat_zone_reconciliation_for_static_pat():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.10.10.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 203.0.113.1 255.255.255.0
object network WEB_REAL
  host 10.10.10.20
  nat (inside,outside) static 203.0.113.20 service tcp 443 8443
access-list OUTSIDE_IN extended permit tcp any object WEB_REAL eq 443
access-group OUTSIDE_IN in interface outside
"""
    analysis = extract_cisco_asa_source(cfg)
    opts = ASAPAMigrationOptions(
        interface_mapping={"inside": "ethernet1/1", "outside": "ethernet1/2"},
        zone_mapping={"inside": "dmz", "outside": "untrust"},
        authorized_configure_interfaces=("ethernet1/1", "ethernet1/2"),
    )
    res = convert(analysis, opts, target_snapshot=_clean_pan_snap())
    assert res.plan.deployment_ready is True
    sec = next(i for i in res.plan.items if i.family == "security_rule")
    f = sec.fields_dict()
    # Pre-NAT destination IP (203.0.113.20) + Post-NAT destination zone (dmz) + Pre-NAT port (8443)!
    assert f["from"] == ("untrust",)
    assert f["to"] == ("dmz",)
    assert any("203.0.113.20" in d for d in f["destination"])
    assert any("8443" in s for s in f["service"])
    nat_rule = next(i for i in res.plan.items if i.family == "nat_rule")
    assert any("translated-port 443" in line for line in res.deployable_commands)
    assert nat_rule.target_name


def test_pan_intrazone_security_level_collapse_and_panorama_blocked():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/2
  nameif dmz
  security-level 50
  ip address 172.16.0.1 255.255.255.0
access-list INSIDE_IN extended permit ip any 172.16.0.0 255.255.255.0
access-group INSIDE_IN in interface inside
"""
    analysis = extract_cisco_asa_source(cfg)
    opts = ASAPAMigrationOptions(
        interface_mapping={"inside": "ethernet1/1", "dmz": "ethernet1/2"},
        zone_mapping={"inside": "shared_zone", "dmz": "shared_zone"},
        authorized_configure_interfaces=("ethernet1/1", "ethernet1/2"),
    )
    res = convert(analysis, opts, target_snapshot=_clean_pan_snap())
    assert res.plan.deployment_ready is False
    assert any(d.code == "POLICY_MATCH_EXPANSION" for d in res.plan.decisions)
    assert res.deployable_commands == ()

    # Panorama management mode must also block
    opts_pano = ASAPAMigrationOptions(management_mode="panorama")
    res_pano = convert(analysis, opts_pano)
    assert res_pano.plan.deployment_ready is False
    assert any("Panorama" in b for b in res_pano.plan.deployment_blockers)


def test_pan_vpn_secret_redacted_and_remote_access_manual():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.10.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
object network LOC
  subnet 10.10.0.0 255.255.255.0
object network REM
  subnet 10.20.0.0 255.255.255.0
access-list CRYPTO_ACL extended permit ip object LOC object REM
crypto ikev1 policy 10
  authentication pre-share
  encryption aes-256
  hash sha256
  group 14
crypto ipsec ikev1 transform-set TS1 esp-aes-256 esp-sha256-hmac
crypto map CMAP 10 match address CRYPTO_ACL
crypto map CMAP 10 set peer 203.0.113.50
crypto map CMAP 10 set ikev1 transform-set TS1
crypto map CMAP interface outside
tunnel-group 203.0.113.50 type ipsec-l2l
tunnel-group 203.0.113.50 ipsec-attributes
  ikev1 pre-shared-key PanSecret999!
tunnel-group RA_VPN type remote-access
"""
    analysis = extract_cisco_asa_source(cfg)
    opts = ASAPAMigrationOptions(
        interface_mapping={"inside": "ethernet1/1", "outside": "ethernet1/2"},
        zone_mapping={"inside": "trust", "outside": "untrust"},
        authorized_configure_interfaces=("ethernet1/1", "ethernet1/2"),
    )
    res = convert(analysis, opts, target_snapshot=_clean_pan_snap())
    assert "PanSecret999!" not in res.candidate_text
    assert res.deployable_commands == ()
    assert "MANUAL_PSK_REQUIRED" in {d.code for d in res.plan.decisions}
    ra = next(i for i in res.plan.items if "RA_VPN" in i.source_references)
    assert ra.planning_status is PlanningStatus.MANUAL_REQUIRED
    gw = next(i for i in res.plan.items if i.section == "ike-gateway")
    assert gw.validation_status is ValidationStatus.BLOCKED


def test_pan_route_admin_dist_mapping_and_out_of_range_blocked():
    cfg_ok = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1
route outside 203.0.113.0 255.255.255.0 198.51.100.3 150
"""
    opts = ASAPAMigrationOptions(
        interface_mapping={"inside": "ethernet1/1", "outside": "ethernet1/2"},
        zone_mapping={"inside": "trust", "outside": "untrust"},
        authorized_configure_interfaces=("ethernet1/1", "ethernet1/2"),
    )
    res_ok = convert(extract_cisco_asa_source(cfg_ok), opts, target_snapshot=_clean_pan_snap())
    assert res_ok.plan.deployment_ready is True
    assert "admin-dist 10" in res_ok.deployable_text
    assert "admin-dist 150" in res_ok.deployable_text
    assert " static-route " in res_ok.deployable_text
    assert " metric " not in res_ok.deployable_text

    for bad_ad in (5, 250):
        cfg_bad = f"""
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
route outside 0.0.0.0 0.0.0.0 198.51.100.2 {bad_ad}
"""
        res_bad = convert(
            extract_cisco_asa_source(cfg_bad),
            ASAPAMigrationOptions(
                interface_mapping={"outside": "ethernet1/2"},
                zone_mapping={"outside": "untrust"},
                authorized_configure_interfaces=("ethernet1/2",),
            ),
            target_snapshot=_clean_pan_snap(),
        )
        assert res_bad.plan.deployment_ready is False
        rt_item = next(i for i in res_bad.plan.items if i.family == "static_route")
        assert rt_item.planning_status is PlanningStatus.MANUAL_REQUIRED
        assert "UNSUPPORTED_SOURCE_FEATURE" in rt_item.decision_codes


def test_pan_physical_shutdown_vs_subinterface_shutdown():
    cfg_phys = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
  shutdown
"""
    res_phys = convert(
        extract_cisco_asa_source(cfg_phys),
        ASAPAMigrationOptions(
            interface_mapping={"inside": "ethernet1/1"},
            zone_mapping={"inside": "trust"},
            authorized_configure_interfaces=("ethernet1/1",),
        ),
        target_snapshot=_clean_pan_snap(),
    )
    assert res_phys.plan.deployment_ready is True
    assert "set network interface ethernet ethernet1/1 link-state down" in res_phys.deployable_commands
    assert not any("layer3 link-state" in line for line in res_phys.deployable_commands)

    cfg_sub = """
interface GigabitEthernet0/0
  no shutdown
interface GigabitEthernet0/0.20
  vlan 20
  nameif dmz
  security-level 50
  ip address 172.16.20.1 255.255.255.0
  shutdown
"""
    res_sub = convert(
        extract_cisco_asa_source(cfg_sub),
        ASAPAMigrationOptions(
            interface_mapping={"GigabitEthernet0/0": "ethernet1/1", "dmz": "ethernet1/1.20"},
            zone_mapping={"dmz": "dmz"},
            authorized_configure_interfaces=("ethernet1/1", "ethernet1/1.20"),
        ),
        target_snapshot=_clean_pan_snap(),
    )
    assert res_sub.plan.deployment_ready is False
    sub_item = next(i for i in res_sub.plan.items if i.target_name == "ethernet1/1.20")
    assert sub_item.planning_status is PlanningStatus.MANUAL_REQUIRED
    assert sub_item.validation_status is ValidationStatus.BLOCKED
    assert "units" not in res_sub.candidate_text or "link-state down" not in res_sub.candidate_text


def test_pan_sysopt_permit_vpn_modes_and_vpn_filter():
    base_vpn = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.10.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
object network LOC
  subnet 10.10.0.0 255.255.255.0
object network REM
  subnet 10.20.0.0 255.255.255.0
access-list CRYPTO_ACL extended permit ip object LOC object REM
crypto ikev1 policy 10
  authentication pre-share
  encryption aes-256
  hash sha256
  group 14
crypto ipsec ikev1 transform-set TS1 esp-aes-256 esp-sha256-hmac
crypto map CMAP 10 match address CRYPTO_ACL
crypto map CMAP 10 set peer 203.0.113.50
crypto map CMAP 10 set ikev1 transform-set TS1
crypto map CMAP interface outside
tunnel-group 203.0.113.50 type ipsec-l2l
tunnel-group 203.0.113.50 ipsec-attributes
  ikev1 pre-shared-key PanSecret999!
"""
    opts = ASAPAMigrationOptions(
        interface_mapping={"inside": "ethernet1/1", "outside": "ethernet1/2"},
        zone_mapping={"inside": "trust", "outside": "untrust"},
        authorized_configure_interfaces=("ethernet1/1", "ethernet1/2"),
    )

    # 1) Default sysopt connection permit-vpn enabled -> warning + bidirectional tunnel rules
    res_on = convert(extract_cisco_asa_source(base_vpn), opts, target_snapshot=_clean_pan_snap())
    assert "SYSOPT_PERMIT_VPN_ACTIVE" in {d.code for d in res_on.plan.decisions}
    vpn_sec_rules = [i for i in res_on.plan.items if i.family == "security_rule" and any("sysopt_permit_vpn:" in r for r in i.source_references)]
    assert len(vpn_sec_rules) == 2
    assert {(r.fields_dict()["from"][0], r.fields_dict()["to"][0]) for r in vpn_sec_rules} == {
        ("trust", "vpn_tun_CMAP_10"),
        ("vpn_tun_CMAP_10", "trust"),
    }

    # 2) Explicit no sysopt connection permit-vpn -> no bypass rules
    res_off = convert(extract_cisco_asa_source(base_vpn + "\nno sysopt connection permit-vpn\n"), opts, target_snapshot=_clean_pan_snap())
    assert "SYSOPT_PERMIT_VPN_ACTIVE" not in {d.code for d in res_off.plan.decisions}
    assert not [i for i in res_off.plan.items if i.family == "security_rule" and any("sysopt_permit_vpn:" in r for r in i.source_references)]

    # 3) vpn-filter with sysopt active -> blocked security_rule + blocker decision
    vpn_with_filter = base_vpn + """
access-list VF_ACL extended permit tcp object REM object LOC eq 443
group-policy GP_SITE internal
group-policy GP_SITE attributes
  vpn-filter value VF_ACL
tunnel-group 203.0.113.50 general-attributes
  default-group-policy GP_SITE
"""
    res_flt = convert(extract_cisco_asa_source(vpn_with_filter), opts, target_snapshot=_clean_pan_snap())
    flt_rule = next(i for i in res_flt.plan.items if i.family == "security_rule" and i.target_name and "VPN_FILTER" in i.target_name)
    assert flt_rule.planning_status is PlanningStatus.MANUAL_REQUIRED
    assert flt_rule.validation_status is ValidationStatus.BLOCKED
    assert any(d.code == "UNSUPPORTED_SOURCE_FEATURE" and flt_rule.item_id in d.affected_items for d in res_flt.plan.decisions)


def test_pan_global_acl_fallback_propagates_blocked_interface_deny():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1
access-list INSIDE_IN extended deny ip object MISSING_HOST 203.0.113.0 255.255.255.0
access-group INSIDE_IN in interface inside
access-list GLOBAL_ACL extended permit tcp any 203.0.113.0 255.255.255.0 eq 443
access-group GLOBAL_ACL global
"""
    opts = ASAPAMigrationOptions(
        interface_mapping={"inside": "ethernet1/1", "outside": "ethernet1/2"},
        zone_mapping={"inside": "trust", "outside": "untrust"},
        authorized_configure_interfaces=("ethernet1/1", "ethernet1/2"),
        allow_default_route_egress=True,
    )
    res = convert(extract_cisco_asa_source(cfg), opts, target_snapshot=_clean_pan_snap())
    assert res.plan.deployment_ready is False
    global_inside_allow = next(
        i for i in res.plan.items if i.family == "security_rule" and any("GLOBAL_ACL@inside:" in r for r in i.source_references)
    )
    assert global_inside_allow.validation_status is ValidationStatus.SEMANTIC_BLOCKED
    global_outside_allow = next(
        i for i in res.plan.items if i.family == "security_rule" and any("GLOBAL_ACL@outside:" in r for r in i.source_references)
    )
    assert global_outside_allow.validation_status is ValidationStatus.VERIFIED


def test_crypto_acl_rejects_deny_and_protocol_specific_selectors():
    from types import SimpleNamespace
    from fwmigrate.conversion.cisco_asa_to_palo_alto.planning.vpn import _crypto_acl_blocker

    permit = SimpleNamespace(action="permit", protocol="ip")
    inactive = SimpleNamespace(action="deny", protocol="ip", inactive=True)
    assert _crypto_acl_blocker([permit, inactive]) is None
    assert _crypto_acl_blocker([inactive])
    assert _crypto_acl_blocker([SimpleNamespace(action="deny", protocol="ip"), permit])
    assert _crypto_acl_blocker([SimpleNamespace(action="permit", protocol="tcp")])
    assert _crypto_acl_blocker([SimpleNamespace(action="permit", protocol="ip", time_range="BusinessHours")])


def test_nat_conflicts_ignore_proven_disjoint_transport_and_keep_unknown_order():
    from fwmigrate.conversion.cisco_asa_to_palo_alto.semantics.nat_overlap import TranslationIndexEntry, detect_pan_nat_conflicts
    from fwmigrate.conversion.cisco_asa_to_palo_alto.semantics.address_space import AddressSpace
    from fwmigrate.conversion.cisco_asa_to_palo_alto.semantics.traffic_match import PortRange
    from fwmigrate.conversion.cisco_asa_to_palo_alto.models import PlanningStatus, ValidationStatus
    from types import SimpleNamespace

    any_addr = AddressSpace.any_v4()
    def entry(key, order, protocol=None, port=None, zone="outside"):
        return TranslationIndexEntry(key, key, "unsupported" if order < 0 else "static_pat", order,
            any_addr, any_addr, any_addr, any_addr, protocol, port, protocol, port,
            "outside", zone, zone, "inbound_dnat")
    blocked = SimpleNamespace(planning_status=PlanningStatus.MANUAL_REQUIRED, validation_status=ValidationStatus.BLOCKED)
    ready = SimpleNamespace(planning_status=PlanningStatus.SUPPORTED, validation_status=ValidationStatus.VERIFIED)
    items = {"early": blocked, "later": ready}
    deps, _ = detect_pan_nat_conflicts([entry("early", 1, 6, PortRange(443, 443)), entry("later", 2, 17, PortRange(443, 443))], items)
    assert deps == {}
    deps, _ = detect_pan_nat_conflicts([entry("early", -1, zone="any"), entry("later", 2, 17, PortRange(443, 443))], items)
    assert deps == {"later": ["early"]}
