"""Tests for Global IP/Object Where-Used analysis and VPN 4-layer Inspector."""

from __future__ import annotations

import json

from fwmigrate.vendors.fortigate.vpn_inspector import build_fortigate_vpn_inspector
from fwmigrate.vendors.fortigate.where_used import search_fortigate_where_used
from fwmigrate.vendors.palo_alto.vpn_inspector import build_paloalto_vpn_inspector
from fwmigrate.vendors.palo_alto.where_used import search_paloalto_where_used
from tests.support.analysis import FG_WHERE_USED_SAMPLE as _FG_SAMPLE
from tests.support.analysis import PA_WHERE_USED_SAMPLE as _PA_SAMPLE
from tests.support.analysis import get_reporter


def test_fortigate_where_used_recursive_groups_and_endpoints():
    reporter = get_reporter("fortigate")
    analysis = reporter.analyze_source(_FG_SAMPLE)

    # IPv4 inside subnet, mapped VIP, recursive nested group (GRP_LVL1 -> GRP_LVL2)
    res_ip = search_fortigate_where_used(analysis.extracted.config, "10.10.1.5")
    assert res_ip["query_type"] == "ip"
    assert {"LAN_HOST_5", "GRP_LVL1", "GRP_LVL2", "VIP_WEB"}.issubset(set(res_ip["resolved_objects"]))
    cats = {c["key"]: c["rows"] for c in res_ip["categories"]}
    assert any(r["name"] == "VIP_WEB" for r in cats["nat_vip_pools"])
    assert any(r["name"] == "Allow-LAN-to-HQ" for r in cats["policies"])
    assert any(r["name"] == "vpn-hq-p2" for r in cats["vpn_and_interfaces"])

    # CIDR query hitting range + cycle-safe groups + IP pool + route
    res_cidr = search_fortigate_where_used(analysis.extracted.config, "10.10.1.0/24")
    assert res_cidr["query_type"] == "cidr"
    assert {"LAN_RANGE", "GRP_CYCLE_A", "GRP_CYCLE_B", "SNAT_POOL"}.issubset(set(res_cidr["resolved_objects"]))
    cats_cidr = {c["key"]: c["rows"] for c in res_cidr["categories"]}
    assert any(r["kind"] == "IP Pool" and r["name"] == "SNAT_POOL" for r in cats_cidr["nat_vip_pools"])
    assert any(r["kind"] == "Interface" and r["name"] == "port2" for r in cats_cidr["vpn_and_interfaces"])

    # Object name query
    res_name = search_fortigate_where_used(analysis.extracted.config, "LAN_HOST_5")
    assert res_name["query_type"] == "name"
    assert "GRP_LVL2" in res_name["resolved_objects"]


def test_paloalto_where_used_and_http_endpoint():
    reporter = get_reporter("palo_alto")
    analysis = reporter.analyze_source(_PA_SAMPLE)

    res = search_paloalto_where_used(analysis.config, "10.10.1.5")
    assert res["query_type"] == "ip"
    assert {"PA_LAN_NET", "PA_GRP_1", "PA_GRP_2"}.issubset(set(res["resolved_objects"]))
    cats = {c["key"]: c["rows"] for c in res["categories"]}
    assert any(r["name"] == "allow-vpn-hq" for r in cats["policies"])
    assert any(r["name"] == "accidental-vpn-snat" for r in cats["nat_vip_pools"])
    assert any(r["name"] == "vpn-pa-hq" for r in cats["vpn_and_interfaces"])


def test_fortigate_vpn_inspector_stitches_4_layers_and_checks():
    reporter = get_reporter("fortigate")
    analysis = reporter.analyze_source(_FG_SAMPLE)
    rows = {row["name"]: row for row in build_fortigate_vpn_inspector(analysis.extracted.config, analysis.derived)}
    assert set(rows) == {"vpn-hq", "vpn-legacy"}
    assert "SUPER_SECRET_FG_PSK" not in json.dumps(rows)

    hq = rows["vpn-hq"]
    assert hq["health"] == "warning"
    assert hq["zones"] == ["VPN-ZONE"]
    assert hq["phase2_count"] == 1
    assert hq["route_count"] == 1
    assert hq["policy_count"] == 1
    assert any(f["code"] == "ACCIDENTAL_NAT" for f in hq["findings"])
    assert not any(f["code"] == "WEAK_CRYPTO" for f in hq["findings"])

    legacy = rows["vpn-legacy"]
    assert legacy["health"] == "disabled"
    codes = {f["code"] for f in legacy["findings"]}
    assert {"TUNNEL_DISABLED", "MISSING_PHASE2", "MISSING_STATIC_ROUTE", "MISSING_ALLOW_POLICY", "LEGACY_IKEV1", "WEAK_CRYPTO"} <= codes


def test_fortigate_vpn_inspector_preserves_policy_order_with_multiple_matches():
    source = _FG_SAMPLE.replace(
        '    edit 10\n        set name "Allow-LAN-to-HQ"',
        '    edit 90\n        set srcintf "vpn-hq" "VPN-ZONE"\n'
        '        set dstintf "vpn-hq"\n        set vpntunnel "vpn-hq"\n    next\n'
        '    edit 10\n        set name "Allow-LAN-to-HQ"',
    )
    assert source != _FG_SAMPLE
    analysis = get_reporter("fortigate").analyze_source(source)
    rows = build_fortigate_vpn_inspector(analysis.extracted.config, analysis.derived)
    hq = next(row for row in rows if row["name"] == "vpn-hq")
    assert [policy["policy_id"] for policy in hq["policies"]] == [90, 10]
    assert hq["policies"][0]["matched_zones"] == ["VPN-ZONE"]


def test_paloalto_vpn_inspector_stitches_4_layers_and_checks():
    reporter = get_reporter("palo_alto")
    analysis = reporter.analyze_source(_PA_SAMPLE)
    rows = {row["name"]: row for row in build_paloalto_vpn_inspector(analysis.config, analysis.derived)}
    assert set(rows) == {"vpn-pa-hq", "vpn-pa-legacy"}
    assert "PA_SECRET_ONE" not in json.dumps(rows)
    assert "PA_SECRET_TWO" not in json.dumps(rows)

    hq = rows["vpn-pa-hq"]
    assert hq["health"] == "warning"
    assert hq["zones"] == ["vpn-z"]
    assert hq["virtual_router"] == "default"
    assert hq["phase2_count"] == 1
    assert hq["route_count"] == 1
    assert hq["policy_count"] == 1
    assert any(f["code"] == "ACCIDENTAL_NAT" for f in hq["findings"])
    assert not any(f["code"] == "WEAK_CRYPTO" for f in hq["findings"])

    legacy = rows["vpn-pa-legacy"]
    assert legacy["health"] == "disabled"
    codes = {f["code"] for f in legacy["findings"]}
    assert {"TUNNEL_DISABLED", "MISSING_PHASE2", "MISSING_TUNNEL_BINDING", "MISSING_STATIC_ROUTE", "MISSING_ALLOW_POLICY", "LEGACY_IKEV1", "WEAK_CRYPTO"} <= codes
