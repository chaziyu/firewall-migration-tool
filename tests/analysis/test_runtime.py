"""Thin analysis runtime checks for recursion, resource limits and traffic simulation."""

from fwmigrate.analysis.objects.reference_graph import ReferenceGraphIndex, build_graph
from fwmigrate.analysis.traffic.packet_trace import trace_fortigate_packet, trace_paloalto_packet
from fwmigrate.infrastructure.cache.analysis_cache import AnalysisCache
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config


_FG_TRACE_CONF = """#config-version=FGT60F-7.4.9-FW-build2829-250101:opmode=0:vdom=0:user=admin
config system interface
    edit "internal"
        set vdom "root"
        set ip 10.10.10.1 255.255.255.0
        set allowaccess https ssh ping
    next
    edit "dmz"
        set vdom "root"
        set ip 172.16.10.1 255.255.255.0
    next
    edit "wan1"
        set vdom "root"
        set ip 198.51.100.2 255.255.255.248
    next
end
config system zone
    edit "Z_LAN"
        set interface "internal"
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 198.51.100.1
        set device "wan1"
    next
end
config firewall vip
    edit "VIP_DMZ"
        set extip 198.51.100.5
        set extintf "wan1"
        set mappedip "172.16.10.50"
    next
end
config firewall policy
    edit 10
        set name "LAN_TO_INET"
        set srcintf "Z_LAN"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
        set nat enable
    next
    edit 20
        set name "WAN_TO_VIP"
        set srcintf "wan1"
        set dstintf "dmz"
        set srcaddr "all"
        set dstaddr "VIP_DMZ"
        set service "HTTPS"
        set action accept
    next
end
"""

_PA_TRACE_XML = """<config version="11.1.0">
  <devices><entry name="fw">
    <deviceconfig><system><ip-address>10.255.0.10</ip-address></system></deviceconfig>
    <network>
      <interface><ethernet>
        <entry name="ethernet1/1"><link-state>up</link-state><layer3><ip><entry name="198.51.100.2/29"/></ip></layer3></entry>
        <entry name="ethernet1/2"><link-state>up</link-state><layer3><ip><entry name="10.10.0.1/24"/></ip></layer3></entry>
      </ethernet></interface>
      <virtual-router><entry name="default">
        <interface><member>ethernet1/1</member><member>ethernet1/2</member></interface>
        <routing-table><ip><static-route>
          <entry name="def"><destination>0.0.0.0/0</destination><interface>ethernet1/1</interface><nexthop><ip-address>198.51.100.1</ip-address></nexthop></entry>
        </static-route></ip></routing-table>
      </entry></virtual-router>
    </network>
    <vsys><entry name="vsys1">
      <zone>
        <entry name="untrust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
        <entry name="trust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
      </zone>
      <rulebase>
        <security><rules>
          <entry name="Allow_HTTPS">
            <from><member>trust</member></from><to><member>untrust</member></to>
            <source><member>any</member></source><destination><member>any</member></destination>
            <service><member>service-https</member></service><action>allow</action>
          </entry>
        </rules></security>
        <nat><rules>
          <entry name="Outbound_NAT">
            <from><member>trust</member></from><to><member>untrust</member></to>
            <source><member>any</member></source><destination><member>any</member></destination>
            <service>any</service>
            <source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface></interface-address></dynamic-ip-and-port></source-translation>
          </entry>
        </rules></nat>
      </rulebase>
    </entry></vsys>
  </entry></devices>
</config>"""


def _row(name, object_id, value, kind="ip_subnet", scope="root"):
    return {"name": name, "object_id": object_id, "normalized_value": value,
            "address_kind": kind, "scope_id": scope, "source_section": "firewall address"}


def test_reference_graph_cycle_detection_and_deep_chain() -> None:
    nodes = ["a", "b", "c", "self", "leaf"]
    edges = [
        ("a", "b", "group_membership", "members", "resolved"),
        ("b", "c", "group_membership", "members", "resolved"),
        ("c", "a", "group_membership", "members", "resolved"),
        ("self", "self", "group_membership", "members", "resolved"),
        ("a", "leaf", "group_membership", "members", "resolved"),
    ]
    graph = build_graph(nodes, edges)
    cycles = graph.detect_cycles()
    cycle_sets = {frozenset(c) for c in cycles}
    assert frozenset({"a", "b", "c"}) in cycle_sets
    assert frozenset({"self"}) in cycle_sets
    assert all("leaf" not in c for c in cycles)

    # Deep chain > Python recursion limit (2000 nodes)
    deep_nodes = [f"n{i}" for i in range(2000)]
    deep_edges = [(f"n{i}", f"n{i+1}", "group_membership", "members", "resolved") for i in range(1999)]
    deep_graph = build_graph(deep_nodes, deep_edges)
    assert deep_graph.detect_cycles() == []
    deps = deep_graph.get_dependencies(["n1999"], direction="reverse")
    assert len(deps[0]) == 1999
    assert deps[0][-1] == "n0"


def test_analysis_cache_accounts_for_native_reference_graph_bytes() -> None:
    nodes = [f"obj_{i}" for i in range(200)]
    edges = [(f"obj_{i}", f"obj_{i+1}", "group_membership", "members", "resolved") for i in range(199)]
    graph = ReferenceGraphIndex.build(nodes, edges)
    native_bytes = graph.memory_usage_bytes()
    assert native_bytes > 0

    cache = AnalysisCache(max_entries=10, max_bytes=10_000_000)
    cache.get_or_load("fortigate", "d1", lambda: graph)
    assert cache.stats()["estimated_bytes"] >= native_bytes


def test_dense_equal_ranges_are_counted_without_pair_materialization():
    from fwmigrate.analysis.objects.usage_index import UsageIndex
    from fwmigrate.analysis.objects.workspace import AddressWorkspace

    count = 1000
    workspace = AddressWorkspace([_row(str(i), str(i), "192.0.2.0/24") for i in range(count)], UsageIndex([], True))
    total = count * (count - 1) // 2
    page = workspace.query("overlaps", {"filter": "equal"}, total - 1, 25)
    assert page["summary"]["equal"] == total and len(page["results"]) == 1
    assert not page["has_more"]
    assert len(workspace.overlaps("", "", "", "").blocks) == count - 1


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


def test_packet_trace_runtime():
    fg = extract_fortigate_config(parse_fortigate_config(_FG_TRACE_CONF)).config
    pa = build_panos_config(_PA_TRACE_XML)
    for trace, cfg, src_ip in (
        (trace_fortigate_packet, fg, "10.10.10.25"),
        (trace_paloalto_packet, pa, "10.10.0.50"),
    ):
        for port in ("", "0", "65536", "443-445", "abc"):
            assert not trace(cfg, src_ip=src_ip, dst_ip="8.8.8.8", dst_port=port)["valid"]
        assert not trace(cfg, src_ip=src_ip, dst_ip="8.8.8.8", protocol="invalid")["valid"]
        result = trace(cfg, src_ip=src_ip, dst_ip="8.8.8.8", dst_port="443", protocol="tcp")
        assert result["valid"] and result["verdict"] == "ALLOW"

    # Missing source-zone evidence must not turn into a wildcard match.
    source = _PA_TRACE_XML.replace(
        '<member>ethernet1/2</member></layer3>',
        '<member>not-the-source-interface</member></layer3>',
    )
    result = trace_paloalto_packet(build_panos_config(source), src_ip="10.10.0.50", dst_ip="8.8.8.8")
    assert result["verdict"] == "INDETERMINATE"
    assert not any(step["stage"] == "Security Policy" for step in result["steps"])
