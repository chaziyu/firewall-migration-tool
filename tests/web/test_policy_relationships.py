"""Selected-record relationship requests use scoped source evidence."""

import io

from fwmigrate.web import create_app

FG = b"""config firewall address
    edit "LAN"
        set subnet 192.0.2.0 255.255.255.0
    next
end
config firewall vip
    edit "WEB"
        set extip 203.0.113.10
        set mappedip "192.0.2.10"
        set extintf "any"
    next
end
config firewall policy
    edit 7
        set name "allow-web"
        set srcaddr "LAN"
        set dstaddr "WEB" "MISSING"
        set service "HTTPS"
        set action accept
    next
end
"""

PAN = b"""<config version="11.1.0"><shared><address>
<entry name="SERVER"><ip-netmask>192.0.2.10/32</ip-netmask></entry>
<entry name="POOL"><ip-netmask>203.0.113.20/32</ip-netmask></entry>
</address><rulebase><security><rules><entry name="allow-server">
<source><member>SERVER</member></source><destination><member>any</member></destination>
<action>allow</action></entry></rules></security><nat><rules><entry name="combined">
<source><member>SERVER</member></source><destination><member>any</member></destination>
<source-translation><dynamic-ip-and-port><translated-address><member>POOL</member></translated-address>
</dynamic-ip-and-port></source-translation>
<destination-translation><translated-address>SERVER</translated-address><translated-port>8443</translated-port></destination-translation>
</entry></rules></nat></rulebase></shared></config>"""


def preview(source, vendor):
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/preview", data={
        "source_vendor": vendor, "file": (io.BytesIO(source), "sample.conf" if vendor == "fortigate" else "sample.xml"),
    })
    assert response.status_code == 200
    return client, response.get_json()


def request_edges(client, data, vendor, section, row):
    response = client.post("/api/preview/section", json={
        "source_vendor": vendor, "source_digest": data["source_digest"],
        "section": section, "relationship_object_id": row["object_id"],
    })
    assert response.status_code == 200
    return response.get_json()["edges"]


def test_fortigate_policy_and_vip_reverse_reference():
    client, data = preview(FG, "fortigate")
    sections = data["sections"]
    policy, = sections["policies"]
    vip, = sections["vips"]
    address, = sections["addresses"]
    edges = request_edges(client, data, "fortigate", "policies", policy)
    by_name = {edge["name"]: edge for edge in edges}
    assert by_name["LAN"]["target"] == {"id": address["object_id"], "section": "addresses"}
    assert by_name["WEB"]["target"] == {"id": vip["object_id"], "section": "vips"}
    assert by_name["MISSING"]["target"] is None
    reverse = request_edges(client, data, "fortigate", "vips", vip)
    edge = next(item for item in reverse if item["direction"] == "incoming")
    assert edge["target"] == {"id": policy["object_id"], "section": "policies"}
    assert edge["target_id"] == vip["object_id"]


def test_pan_nat_translation_references_and_policy_scope():
    client, data = preview(PAN, "palo_alto")
    sections = data["sections"]
    policy, = sections["policies"]
    addresses = {row["name"]: row["object_id"] for row in sections["addresses"]}
    policy_edges = request_edges(client, data, "palo_alto", "policies", policy)
    assert any(edge["name"] == "SERVER" and edge["target_id"] == addresses["SERVER"] for edge in policy_edges)
    nat, = sections["nat"]
    edges = request_edges(client, data, "palo_alto", "nat", nat)
    assert any(edge["field"].startswith("source_translation.") and edge["target_id"] == addresses["POOL"] for edge in edges)
    assert any(edge["field"].startswith("destination_translation.") and edge["target_id"] == addresses["SERVER"] for edge in edges)


def test_rejects_invalid_identity_and_speculative_loading():
    client, data = preview(FG, "fortigate")
    row, = data["sections"]["policies"]
    payload = {"source_vendor": "fortigate", "source_digest": data["source_digest"], "section": "policies",
               "relationship_object_id": row["object_id"]}
    assert client.post("/api/preview/section", json={**payload, "relationship_object_id": "invalid"}).status_code == 400
    assert client.post("/api/preview/section", json={**payload, "prefetch": True}).status_code == 409


def test_sdwan_zone_consumers_use_scoped_reference_evidence():
    from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
    from fwmigrate.source_reporting.policy_relationships import fortigate_sdwan_consumers
    from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
    from fwmigrate.vendors.fortigate.model.routing.static_route import FGStaticRoute
    from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANSettings, FGSDWANZone
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.relationships.references import build_reference_index

    owner = FGSDWANSettings(vdom="a", zones=[FGSDWANZone(name="internet")])
    config = FortiGateConfig(
        network={
            "sdwan_settings": [owner, FGSDWANSettings(vdom="b", zones=[FGSDWANZone(name="internet")])],
        },
        firewall={
            "firewall_policies": [
                FGFirewallPolicy(policy_id=1, vdom="a", name="local", dstintf=["internet"]),
                FGFirewallPolicy(policy_id=1, vdom="b", name="other", dstintf=["internet"]),
            ],
        },
        routing={
            "static_routes": [
                FGStaticRoute(seq_num=1, vdom="a", dst="0.0.0.0/0", sdwan_zone=["internet"]),
                FGStaticRoute(seq_num=2, vdom="b", dst="0.0.0.0/0", sdwan_zone=["internet"]),
            ],
        },
    )
    owner_id = fortigate_owner_id("sdwan", config.network.sdwan_settings[0], 0)
    edges = fortigate_sdwan_consumers(config, build_reference_index(config), owner_id)
    assert [(edge["category"], edge["scope"], edge["zone"]) for edge in edges] == [
        ("Policy consumers", "a", "internet"), ("Route consumers", "a", "internet"),
    ]
    assert all(edge["target_id"] == owner_id and edge["direction"] == "incoming" for edge in edges)
    assert all(edge["status"] == "resolved" for edge in edges)


def test_sdwan_duplicate_zones_do_not_assert_consumer_links():
    from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
    from fwmigrate.source_reporting.policy_relationships import fortigate_sdwan_consumers
    from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
    from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANSettings, FGSDWANZone
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.relationships.references import build_reference_index

    config = FortiGateConfig(
        network={
            "sdwan_settings": [FGSDWANSettings(vdom="root", zones=[FGSDWANZone(name="internet"), FGSDWANZone(name="internet")])],
        },
        firewall={"firewall_policies": [FGFirewallPolicy(policy_id=1, vdom="root", dstintf=["internet"])]},
    )
    owner_id = fortigate_owner_id("sdwan", config.network.sdwan_settings[0], 0)
    assert fortigate_sdwan_consumers(config, build_reference_index(config), owner_id) == []


def test_sdwan_member_and_nat_consumers_remain_scoped():
    from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
    from fwmigrate.source_reporting.policy_relationships import fortigate_sdwan_consumers
    from fwmigrate.vendors.fortigate.model.nat.central_snat import FGCentralSNAT
    from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
    from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANSettings, FGSDWANMember, FGSDWANZone
    from fwmigrate.vendors.fortigate.model.routing.bgp import FGBGPNeighbor, FGBGPSettings
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.relationships.references import build_reference_index

    owner = FGSDWANSettings(vdom="a", zones=[FGSDWANZone(name="internet")],
                    members=[FGSDWANMember(seq_num=1, interface="wan1", zone="internet")])
    config = FortiGateConfig(
        network={"sdwan_settings": [owner], "interfaces": [FGInterface(name="wan1", vdom="a")]},
        nat={
            "central_snat_rules": [FGCentralSNAT(policy_id=1, vdom="a", dstintf=["internet"]),
                          FGCentralSNAT(policy_id=2, vdom="b", dstintf=["internet"])],
        },
        routing={
            "bgp_settings": [FGBGPSettings(vdom="a", neighbors=[FGBGPNeighbor(ip="192.0.2.1", interface="wan1")]),
                        FGBGPSettings(vdom="b", neighbors=[FGBGPNeighbor(ip="192.0.2.2", interface="wan1")])],
        },
    )
    edges = fortigate_sdwan_consumers(config, build_reference_index(config),
                                     fortigate_owner_id("sdwan", config.network.sdwan_settings[0], 0))
    assert [(edge["category"], edge["scope"]) for edge in edges] == [
        ("Central SNAT consumers", "a"), ("BGP neighbors", "a"),
    ]
    assert edges[1]["member"] == 1
