from __future__ import annotations

import sys

from fwmigrate.analysis.objects.ip_index import build_ip_index
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress, FGAddressGroup
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.policy_lookup import evaluate_fortigate_policy_lookup
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.firewall.security_rule import PANSecurityRule
from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress, PANAddressGroup
from fwmigrate.vendors.palo_alto.policy_lookup import evaluate_paloalto_policy_lookup
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope


def test_ip_index_v4_v6_wildcard_and_boundaries() -> None:
    records = [
        (1, "10.0.0.0/24"),
        (2, "10.0.0.5-10.0.0.20"),
        (3, "10.0.0.10 255.255.255.255"),
        (4, "192.168.1.0 255.255.255.0"),
        (5, "172.16.0.1 255.0.255.255"),  # non-contiguous wildcard
        (6, "2001:db8::/32"),
        (7, "2001:db8::10-2001:db8::20"),
        (8, "0.0.0.0/0"),
        (9, "invalid-fqdn.example.com"),
    ]
    idx = build_ip_index(records)

    assert idx.query_ip("10.0.0.10") == [1, 2, 3, 8]
    assert idx.query_subnet("10.0.0.0/25") == [1, 2, 3, 8]
    assert idx.query_range("10.0.0.1", "10.0.0.4") == [1, 8]
    assert idx.query_ip("172.99.0.1") == [5, 8]
    assert idx.query_ip("172.99.1.1") == [8]
    assert idx.query_ip("2001:db8::15") == [6, 7]
    assert idx.query_ip("2001:db9::1") == []
    assert idx.query_ip("not-an-ip") == []

    batch = idx.batch_match(["192.168.1.55", "2001:db8::15", "255.255.255.255"])
    assert batch == [[4, 8], [6, 7], [8]]
    assert idx.memory_usage_bytes() > 0
    assert sys.getsizeof(idx) >= idx.memory_usage_bytes()


def test_fortigate_policy_lookup_matches_expected_rules() -> None:
    cfg = FortiGateConfig(
        objects={
            "addresses": [
                FGAddress(name="net-a", vdom="root", subnet="10.10.0.0/16"),
                FGAddress(name="host-ex", vdom="root", subnet="10.10.1.50/32"),
                FGAddress(name="fqdn-app", vdom="root", fqdn="app.example.com"),
            ],
            "address_groups": [
                FGAddressGroup(name="grp-a", vdom="root", members=["net-a"], exclude="enable", exclude_members=["host-ex"]),
            ],
        },
        firewall={
            "firewall_policies": [
                FGFirewallPolicy(policy_id=1, name="deny-ex", vdom="root", srcaddr=["grp-a"], dstaddr=["all"], action="deny"),
                FGFirewallPolicy(policy_id=2, name="allow-neg", vdom="root", srcaddr=["host-ex"], srcaddr_negate="enable", dstaddr=["all"], action="accept"),
                FGFirewallPolicy(policy_id=3, name="allow-inline", vdom="root", srcaddr=["10.10.1.50/32"], dstaddr=["all"], action="accept"),
            ],
        },
    )

    expected_fg = {
        "10.10.1.50": (True, "ACCEPT", "allow-inline"),
        "10.10.2.10": (True, "DENY", "deny-ex"),
        "app.example.com": (True, "ACCEPT", "allow-neg"),
    }
    for src, (matched, action, rule_name) in expected_fg.items():
        res = evaluate_fortigate_policy_lookup(cfg, src_addr=src, dst_addr="198.51.100.1")
        assert res["matched"] is matched
        assert res["action"] == action
        assert res["match"]["name"] == rule_name


def test_palo_alto_policy_lookup_matches_expected_rules() -> None:
    from fwmigrate.vendors.palo_alto.model.firewall.config import PANFirewallConfig
    from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
    vsys1 = PANSourceScope(kind="vsys", name="vsys1")
    cfg = PANOSConfig(
        objects=PANObjectConfig(
            addresses=[
                PANAddress(name="srv-1", scope=vsys1, ip_netmask="10.20.0.0/24", source_path="vsys1/address"),
                PANAddress(name="fqdn-1", scope=vsys1, fqdn="api.example.com", source_path="vsys1/address"),
            ],
            address_groups=[
                PANAddressGroup(name="grp-1", scope=vsys1, static_members=["srv-1"], source_path="vsys1/address-group"),
            ],
        ),
        firewall=PANFirewallConfig(
            security_rules=[
                PANSecurityRule(name="r1", scope=vsys1, source=["grp-1"], destination=["any"], action="allow", source_path="vsys1/security"),
                PANSecurityRule(name="r2", scope=vsys1, source=["srv-1"], negate_source="yes", destination=["any"], action="deny", source_path="vsys1/security"),
            ],
        ),
    )

    expected_pa = {
        "10.20.0.5": (True, "ALLOW", "r1"),
        "10.99.0.5": (True, "DENY", "r2"),
        "api.example.com": (True, "DENY", "r2"),
    }
    for src, (matched, action, rule_name) in expected_pa.items():
        res = evaluate_paloalto_policy_lookup(cfg, src_addr=src, dst_addr="8.8.8.8")
        assert res["matched"] is matched
        assert res["action"] == action
        assert res["match"]["name"] == rule_name
