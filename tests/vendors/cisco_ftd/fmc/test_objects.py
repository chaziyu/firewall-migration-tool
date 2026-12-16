import json

from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source


def test_address_types_groups_system_objects_and_domain_ownership():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-child", "name": "Global/Child"},
        "objects": {
            "networkaddresses": [
                {"id": "h1", "name": "Host-1", "type": "Host", "value": "10.0.0.10", "overridable": True},
                {"id": "n1", "name": "Net-1", "type": "Network", "value": "10.0.0.0/24"},
                {"id": "r1", "name": "Range-1", "type": "Range", "value": "10.0.0.1-10.0.0.50"},
                {"id": "f1", "name": "FQDN-1", "type": "FQDN", "value": "app.example.com", "lookupType": "IPV4"},
                {"id": "w1", "name": "Wild-1", "type": "Wildcard", "value": "10.0.0.0", "wildcardMask": "0.0.0.255"},
                {
                    "id": "v6",
                    "name": "IPv6-Any",
                    "type": "Network",
                    "value": "::/0",
                    "addressFamily": "IPv6",
                    "isSystemDefined": True,
                    "metadata": {"domain": {"id": "dom-global", "name": "Global"}},
                },
            ],
            "networkgroups": [
                {
                    "id": "g1",
                    "name": "Nested-Group",
                    "objects": [{"id": "h1", "name": "Host-1", "type": "Host"}],
                    "literals": [{"type": "Network", "value": "192.168.1.0/24"}],
                    "metadata": {"domain": {"id": "dom-global", "name": "Global"}, "readOnly": {"state": True}},
                }
            ],
        },
        "collection": {"status": "SUCCESS", "parts": []},
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    addrs = {a.source_id: a for a in result.config.network_addresses}
    assert set(addrs) == {"h1", "n1", "r1", "f1", "w1", "v6"}
    assert addrs["h1"].overridable is True
    assert addrs["h1"].owner_domain_id == "dom-child"
    assert addrs["f1"].fqdn_lookup_type == "IPV4"
    assert addrs["w1"].wildcard_mask == "0.0.0.255"
    assert addrs["v6"].address_family == "IPv6"
    assert addrs["v6"].is_system_defined is True
    assert addrs["v6"].owner_domain_id == "dom-global"
    assert addrs["v6"].owner_domain_name == "Global"

    grp = result.config.network_groups[0]
    assert grp.is_system_defined is True
    assert grp.owner_domain_id == "dom-global"
    assert grp.members[0].source_id == "h1"
    assert grp.literal_members[0].value == "192.168.1.0/24"




def test_service_objects_ports_icmp_and_nested_groups():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "objects": {
            "protocolportobjects": [
                {
                    "id": "svc-https",
                    "name": "HTTPS",
                    "protocol": "TCP",
                    "port": "443",
                    "isSystemDefined": True,
                },
                {
                    "id": "svc-range",
                    "name": "High-Ports",
                    "protocol": "TCP",
                    "port": "8000",
                    "endPort": "8080",
                },
            ],
            "icmpv4objects": [
                {
                    "id": "svc-icmp",
                    "name": "Echo-Request",
                    "protocol": "ICMP",
                    "icmpType": 8,
                    "icmpCode": 0,
                }
            ],
            "portobjectgroups": [
                {
                    "id": "pg-web",
                    "name": "Web-Services",
                    "objects": [
                        {"id": "svc-https", "name": "HTTPS", "type": "ProtocolPortObject"},
                        {"id": "pg-inner", "name": "Inner-Group", "type": "PortObjectGroup"},
                    ],
                },
                {
                    "id": "pg-inner",
                    "name": "Inner-Group",
                    "objects": [{"id": "svc-range", "name": "High-Ports", "type": "ProtocolPortObject"}],
                },
            ],
        },
        "collection": {"status": "SUCCESS", "parts": []},
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    svcs = {s.source_id: s for s in result.config.protocol_port_objects}
    assert set(svcs) == {"svc-https", "svc-range", "svc-icmp"}
    assert svcs["svc-https"].is_system_defined is True
    assert svcs["svc-range"].port == "8000"
    assert svcs["svc-range"].end_port == "8080"
    assert svcs["svc-icmp"].icmp_type == 8
    assert svcs["svc-icmp"].icmp_code == 0

    groups = {g.source_id: g for g in result.config.port_object_groups}
    assert len(groups["pg-web"].members) == 2
    assert groups["pg-web"].members[1].source_id == "pg-inner"
