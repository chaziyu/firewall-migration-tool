"""Tests for Phase 3 Longest-Prefix-Match (LPM) Route Lookup."""

from __future__ import annotations

from fwmigrate.analysis.traffic.route_lookup import (
    lookup_fortigate_route,
    lookup_paloalto_route,
)
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config

_FG_ROUTE_CONF = """#config-version=FGT60F-7.4.9-FW-build2829-250101:opmode=0:vdom=0:user=admin
config system interface
    edit "internal"
        set vdom "root"
        set ip 10.10.10.1 255.255.255.0
    next
    edit "down_if"
        set vdom "root"
        set status down
        set ip 10.10.10.1 255.255.255.128
    next
    edit "wan1"
        set vdom "root"
        set ip 198.51.100.2 255.255.255.248
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 198.51.100.1
        set device "wan1"
        set distance 10
        set priority 0
    next
    edit 2
        set dst 10.20.0.0 255.255.0.0
        set gateway 10.10.10.254
        set device "internal"
        set distance 10
        set priority 5
    next
    edit 3
        set dst 10.20.0.0 255.255.0.0
        set gateway 10.10.10.253
        set device "internal"
        set distance 5
        set priority 10
    next
    edit 4
        set dst 10.20.5.0 255.255.255.0
        set status disable
        set gateway 10.10.10.250
        set device "internal"
    next
end
config router policy
    edit 1
        set input-device "internal"
        set src "10.10.10.0/24"
        set gateway 198.51.100.1
        set output-device "wan1"
    next
end
"""

_PA_ROUTE_XML = """<config version="11.1.0">
  <devices><entry name="fw">
    <network>
      <interface><ethernet>
        <entry name="ethernet1/1"><link-state>up</link-state><layer3><ip><entry name="198.51.100.2/29"/></ip></layer3></entry>
        <entry name="ethernet1/2"><link-state>up</link-state><layer3><ip><entry name="10.10.0.1/24"/></ip></layer3></entry>
        <entry name="ethernet1/3"><link-state>down</link-state><layer3><ip><entry name="10.10.0.1/25"/></ip></layer3></entry>
      </ethernet></interface>
      <virtual-router>
        <entry name="vr-main">
          <interface><member>ethernet1/1</member><member>ethernet1/2</member></interface>
          <admin-dists><static>10</static></admin-dists>
          <routing-table><ip><static-route>
            <entry name="default"><destination>0.0.0.0/0</destination><interface>ethernet1/1</interface><nexthop><ip-address>198.51.100.1</ip-address></nexthop><metric>10</metric></entry>
            <entry name="corp_a"><destination>10.50.0.0/16</destination><interface>ethernet1/2</interface><nexthop><ip-address>10.10.0.254</ip-address></nexthop><metric>20</metric></entry>
            <entry name="corp_b"><destination>10.50.0.0/16</destination><interface>ethernet1/2</interface><nexthop><ip-address>10.10.0.253</ip-address></nexthop><metric>5</metric></entry>
          </static-route></ip></routing-table>
        </entry>
      </virtual-router>
    </network>
  </entry></devices>
</config>"""


def test_fortigate_lpm_route_lookup_and_tie_breakers():
    cfg = extract_fortigate_config(parse_fortigate_config(_FG_ROUTE_CONF)).config

    bad = lookup_fortigate_route(cfg, "not-an-ip")
    assert bad["valid"] is False

    connected = lookup_fortigate_route(cfg, "10.10.10.55")
    assert connected["valid"] is True
    assert connected["winner"]["type"] == "Connected"
    assert connected["winner"]["interface"] == "internal"
    assert connected["active_policy_routes"] == 1

    # Equal /16 prefix: lower distance (5 vs 10) wins, disabled /24 excluded
    tie = lookup_fortigate_route(cfg, "10.20.5.9")
    assert tie["winner"]["destination"] == "10.20.0.0/16"
    assert tie["winner"]["gateway"] == "10.10.10.253"
    assert tie["winner"]["distance"] == 5
    assert len(tie["candidates"]) == 3  # 2 static /16 + 1 default 0/0


def test_paloalto_lpm_route_lookup_connected_and_metric_tie_breaker():
    cfg = build_panos_config(_PA_ROUTE_XML)

    bad = lookup_paloalto_route(cfg, "999.1.1.1")
    assert bad["valid"] is False

    conn = lookup_paloalto_route(cfg, "10.10.0.25")
    assert conn["valid"] is True
    assert conn["winner"]["type"] == "Connected"
    assert conn["winner"]["interface"] == "ethernet1/2"
    assert conn["virtual_routers"] == ["vr-main"]

    tie = lookup_paloalto_route(cfg, "10.50.1.2")
    assert tie["winner"]["route_name"] == "corp_b"
    assert tie["winner"]["metric"] == 5
    assert "10.10.0.253" in tie["winner"]["next_hop"]


def test_fortigate_implicit_sdwan_default_and_candidate_members():
    cfg = extract_fortigate_config(parse_fortigate_config("""
config system interface
    edit "wan1"
        set ip 192.0.2.2 255.255.255.0
    next
    edit "wan2"
        set mode pppoe
    next
    edit "down"
        set status down
    next
end
config system sdwan
    set status enable
    config members
        edit 1
            set interface "wan1"
            set gateway 192.0.2.1
        next
        edit 2
            set interface "wan2"
        next
        edit 3
            set interface "down"
        next
    end
end
config router static
    edit 1
        set sdwan-zone "virtual-wan-link" "SASE"
    next
end
""")).config
    result = lookup_fortigate_route(cfg, "203.0.113.7")
    assert result["winner"]["destination"] == "0.0.0.0/0"
    assert result["winner"]["distance"] == 1
    assert result["candidate_interfaces"] == ["wan1", "wan2"]
    assert result["ambiguous"] is True
    assert result["selection_status"] == "unverified"

def test_fortigate_vrf_contexts_are_not_ranked_together():
    cfg = extract_fortigate_config(parse_fortigate_config(_FG_ROUTE_CONF)).config
    internal = next(row for row in cfg.network.interfaces if row.name == "internal")
    cfg.network.interfaces.append(internal.model_copy(update={"name": "tenant", "vrf": 10, "ip": "10.20.5.1 255.255.255.0"}))
    result = lookup_fortigate_route(cfg, "10.20.5.9")
    assert result["winner"] is None
    assert result["multiple_contexts"]
    assert lookup_fortigate_route(cfg, "10.20.5.9", vrf=0)["winner"]["destination"] == "10.20.0.0/16"
    assert lookup_fortigate_route(cfg, "10.20.5.9", vrf=10)["winner"]["interface"] == "tenant"


def test_paloalto_no_install_and_multicast_are_not_unicast_candidates():
    cfg = build_panos_config(_PA_ROUTE_XML)
    routes = cfg.routing.virtual_routers[0].static_routes
    routes.append(routes[0].model_copy(update={"name": "not-installed", "destination": "10.50.1.0/24", "route_table": "no-install"}))
    routes.append(routes[0].model_copy(update={"name": "multicast", "destination": "10.50.1.0/24", "route_table": "multicast"}))
    assert lookup_paloalto_route(cfg, "10.50.1.2")["winner"]["route_name"] == "corp_b"


def test_paloalto_multiple_routers_do_not_produce_global_winner():
    cfg = build_panos_config(_PA_ROUTE_XML)
    cfg.routing.virtual_routers.append(cfg.routing.virtual_routers[0].model_copy(update={"name": "isolated"}))
    result = lookup_paloalto_route(cfg, "10.50.1.2")
    assert result["winner"] is None
    assert result["multiple_contexts"]
    assert lookup_paloalto_route(cfg, "10.50.1.2", virtual_router="vr-main")["winner"]["route_name"] == "corp_b"

def test_configured_gateway_dependency_is_evidence_not_live_resolution():
    cfg = extract_fortigate_config(parse_fortigate_config(_FG_ROUTE_CONF)).config
    result = lookup_fortigate_route(cfg, "10.20.5.9")
    assert result["winner"]["next_hop_state"] == "Connected gateway evidence"
    assert result["winner"]["next_hop_evidence"][0]["interface"] == "internal"


def test_gateway_dependency_loop_is_bounded():
    from fwmigrate.analysis.traffic.route_lookup import _gateway_evidence

    calls = []
    def lookup(address):
        calls.append(address)
        return {"best_candidates": [{"type": "Static", "destination": "192.0.2.0/24", "prefix_len": 24,
                                     "interface": "-", "gateway": address}]}
    state, chain = _gateway_evidence("192.0.2.1", lookup, destination="198.51.100.1", interface="-")
    assert state == "Dependency loop"
    assert len(calls) == len(chain) == 1
